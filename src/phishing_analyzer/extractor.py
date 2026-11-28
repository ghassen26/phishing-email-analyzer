"""Passive IOC extraction, refanging/defanging, punycode normalization, and link-mismatch detection.

Safety Guarantees
-----------------
- **Strictly offline / passive**: Never performs DNS resolution, socket connections, or HTTP
  requests. All URL, domain, IP, HTML, and attachment operations run purely in memory.
- **Attachment safety**: Attachment payloads are hashed in memory with `hashlib.sha256` and
  never written to disk or executed.
- **False-positive protection**: Visible anchor domains (e.g., `microsoft.com` in
  `<a href="https://evil.example.org">https://microsoft.com</a>`) are recorded on
  `ExtractedLink.anchor_domain` to flag spoofing, but are NOT added to `IOCBundle.domains`
  so legitimate decoy brands are not treated as malicious infrastructure.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import SplitResult, urlsplit, urlunsplit

from phishing_analyzer.models import (
    AttachmentIOC,
    ExtractedIP,
    ExtractedLink,
    IOCBundle,
    ParsedEmail,
    RawAttachment,
)
from phishing_analyzer.qr import (
    MAX_QR_IMAGES_PER_EMAIL,
    MAX_QR_IMAGE_BYTES,
    decode_qr_png_bytes,
)

SUPPORTED_URL_SCHEMES = frozenset({"http", "https", "ftp"})

# Common file extensions excluded when checking whether bare (scheme-less) text is a domain
COMMON_FILE_EXTENSIONS = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf",
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "webp", "ico",
    "zip", "rar", "7z", "tar", "gz", "iso", "img",
    "exe", "dll", "msi", "scr", "bat", "cmd", "ps1", "vbs", "vbe",
    "js", "jse", "wsf", "hta", "lnk", "pif", "jar",
    "docm", "xlsm", "pptm", "dotm", "xltm",
    "html", "htm", "shtml", "xml", "json", "eml", "msg",
})
_COMMON_FILE_EXTENSIONS = COMMON_FILE_EXTENSIONS

# Recognized TLDs used when scanning multi-word text (anchor labels or display names) for bare
# domains so prose punctuation typos (e.g. `Click here.Thank you` or `St.Louis`) do not false-positive
RECOGNIZED_BARE_DOMAIN_TLDS = frozenset({
    "example", "test", "invalid", "localhost", "local", "internal", "corp", "lan", "home", "arpa",
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "name", "pro", "coop", "aero",
    "io", "ai", "co", "me", "tv", "cc", "ws", "bz", "nu", "to", "sh", "gg", "ly", "gl", "fm", "am",
    "im", "vc", "la", "app", "dev", "page", "web", "cloud", "tech", "online", "site", "website",
    "space", "store", "shop", "link", "click", "live", "news", "blog", "email", "mail", "support",
    "help", "center", "services", "solutions", "systems", "network", "digital", "media", "group",
    "company", "team", "agency", "consulting", "partners", "ventures", "capital", "finance",
    "financial", "bank", "pay", "money", "credit", "accountant", "tax", "legal", "law", "security",
    "secure", "trust", "verify", "login", "auth", "portal", "host", "hosting", "domains", "one",
    "work", "top", "xyz", "club", "vip", "icu", "cyou", "cfd", "sbs", "rest", "bar", "buzz",
    "monster", "quest", "uno", "pw", "gq", "tk", "ml", "cf", "ga", "zip", "mov",
    "us", "uk", "ca", "au", "nz", "ie", "de", "fr", "nl", "be", "lu", "ch", "at", "it", "es", "pt",
    "se", "no", "dk", "fi", "is", "pl", "cz", "sk", "hu", "ro", "bg", "gr", "hr", "si", "ee", "lv",
    "lt", "ua", "ru", "by", "tr", "il", "ae", "sa", "qa", "kw", "eg", "za", "ng", "ke", "ma", "in",
    "pk", "bd", "lk", "sg", "my", "id", "ph", "th", "vn", "jp", "kr", "cn", "hk", "tw", "mo", "br",
    "ar", "cl", "pe", "uy", "ve", "mx", "cr", "pa",
})

_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_IPV6_ULA_NETWORK = ipaddress.ip_network("fc00::/7")

# Refanging patterns for already-defanged URLs, domains, IPs, and emails
_DEFANGED_SCHEME_RE = re.compile(r"\bhxxp(s?)\b", re.IGNORECASE)
_DEFANGED_FXP_RE = re.compile(r"\bfxp\b", re.IGNORECASE)
_DEFANGED_COLON_SLASH_RE = re.compile(r"\[:\]//|\[:\/\/\]")
_DEFANGED_DOT_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE)
_DEFANGED_COLON_RE = re.compile(r"\[:\]")
_DEFANGED_AT_RE = re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.IGNORECASE)
_DEFANGED_SLASH_RE = re.compile(r"\[/\]")

# URL & IP extraction patterns applied after refanging text
_URL_IN_TEXT_RE = re.compile(
    r"(?<![a-zA-Z0-9+.-])(?:https?|ftp)://[^\s<>\"'`\x00-\x1f]+",
    re.IGNORECASE,
)
_IPV4_CANDIDATE_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
# Require at least two colons and hex/colon chars for IPv6 candidates in prose
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])"
    r"|(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])"
    r"|(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){1,7}:(?![0-9a-fA-F:])"
    r"|(?<![0-9a-fA-F:])::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])"
)

_ASCII_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_TLD_LABEL_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_TRAILING_URL_PUNCT = ".,;:!?'\"`>)"


def extract_iocs(parsed_email: ParsedEmail) -> IOCBundle:
    """Extract, normalize, classify, and deduplicate all IOCs from a ParsedEmail."""
    url_map: dict[str, ExtractedLink] = {}
    domain_set: dict[str, None] = {}
    ip_map: dict[str, ExtractedIP] = {}

    def _add_domain(candidate: str) -> None:
        norm = normalize_domain(candidate)
        if norm is not None:
            domain_name, _is_puny = norm
            domain_set.setdefault(domain_name, None)

    def _add_ip(candidate: str, *, source: str) -> None:
        parsed_ip = classify_ip(candidate, source=source)
        if parsed_ip is not None:
            ip_map.setdefault(parsed_ip.ip, parsed_ip)

    def _add_link(link: ExtractedLink) -> None:
        dedup_key = _canonical_url_key(link.url)
        existing = url_map.get(dedup_key)
        if existing is None:
            url_map[dedup_key] = link
        else:
            # Prefer HTML/QR context (especially domain-mismatch evidence) over plain-text duplicates
            if link.has_domain_mismatch and not existing.has_domain_mismatch:
                url_map[dedup_key] = link
            elif existing.source == "plain" and link.source != "plain":
                url_map[dedup_key] = link

        # Classify URL host into either IP list or Domain list
        if classify_ip(link.domain, source="url") is not None:
            _add_ip(link.domain, source="url")
        else:
            _add_domain(link.domain)

    # 1. Sender header domains (From, Reply-To, Return-Path)
    for addr in (
        parsed_email.headers.from_addr,
        parsed_email.headers.reply_to,
        parsed_email.headers.return_path,
    ):
        if addr is not None and addr.domain:
            _add_domain(addr.domain)

    # 2. Connecting IPs from Received hop chain
    for hop in parsed_email.headers.received_chain:
        if hop.ip:
            _add_ip(hop.ip, source="received")

    # 3. HTML links (preserving visible anchor text) + visible HTML text URLs/IPs
    if parsed_email.html_body:
        html_links, visible_html_text = _extract_from_html(parsed_email.html_body)
        for link in html_links:
            _add_link(link)
        for text_link in extract_urls_from_text(visible_html_text, source="html_text"):
            _add_link(text_link)
        for body_ip in extract_ips_from_text(visible_html_text, source="body"):
            ip_map.setdefault(body_ip.ip, body_ip)

    # 4. Plain-text URLs and IPs
    if parsed_email.plain_body:
        for text_link in extract_urls_from_text(parsed_email.plain_body, source="plain"):
            _add_link(text_link)
        for body_ip in extract_ips_from_text(parsed_email.plain_body, source="body"):
            ip_map.setdefault(body_ip.ip, body_ip)

    # 5. Passive local QR code URL extraction from PNG attachments / inline CID images
    qr_images_checked = 0
    for att in parsed_email.attachments:
        if qr_images_checked >= MAX_QR_IMAGES_PER_EMAIL:
            break
        is_png = (
            att.content_type == "image/png"
            or att.filename.lower().endswith(".png")
            or att.payload.startswith(b"\x89PNG\r\n\x1a\n")
        )
        if not is_png:
            continue
        qr_images_checked += 1
        qr_source = f"qr:{att.filename}"
        for qr_text in decode_qr_png_bytes(att.payload):
            for qr_link in extract_urls_from_text(qr_text, source=qr_source):
                _add_link(qr_link)

    # 6. Attachment metadata & in-memory SHA-256 digests
    attachment_iocs = _extract_attachment_iocs(parsed_email.attachments)

    return IOCBundle(
        urls=tuple(url_map.values()),
        domains=tuple(domain_set.keys()),
        ips=tuple(ip_map.values()),
        attachments=attachment_iocs,
    )


def refang_text(text: str) -> str:
    """Convert common SOC defanging notations (`hxxps`, `[.]`, `[:]`, `[@]`) back to canonical form."""
    if not text:
        return ""
    result = _DEFANGED_COLON_SLASH_RE.sub("://", text)
    result = _DEFANGED_SCHEME_RE.sub(lambda m: f"http{m.group(1).lower()}", result)
    result = _DEFANGED_FXP_RE.sub("ftp", result)
    result = _DEFANGED_DOT_RE.sub(".", result)
    result = _DEFANGED_COLON_RE.sub(":", result)
    result = _DEFANGED_AT_RE.sub("@", result)
    result = _DEFANGED_SLASH_RE.sub("/", result)
    return result


def defang_url(url: str) -> str:
    """Idempotently defang a URL (`hxxps://login[.]example[.]com/path`) for safe Markdown output."""
    canonical = refang_text(url).strip()
    try:
        parts = urlsplit(canonical)
    except ValueError:
        return canonical.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")

    scheme_lower = parts.scheme.lower()
    if scheme_lower == "https":
        safe_scheme = "hxxps"
    elif scheme_lower == "http":
        safe_scheme = "hxxp"
    elif scheme_lower == "ftp":
        safe_scheme = "fxp"
    else:
        safe_scheme = scheme_lower

    netloc = parts.netloc
    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo_raw, _, hostport = netloc.rpartition("@")
        userinfo = f"{userinfo_raw.replace('.', '[.]')}[@]"

    # Separate bracketed IPv6 vs hostname/IPv4 + optional port
    if hostport.startswith("[") and "]" in hostport:
        v6_lit, _, remainder = hostport[1:].partition("]")
        safe_hostport = f"[{v6_lit.replace(':', '[:]').replace('.', '[.]')}]{remainder}"
    else:
        host_only, sep, port_part = hostport.partition(":")
        safe_hostport = f"{host_only.replace('.', '[.]')}{sep}{port_part}"

    rebuilt = urlunsplit(
        SplitResult(
            scheme=safe_scheme,
            netloc=f"{userinfo}{safe_hostport}",
            path=parts.path,
            query=parts.query,
            fragment=parts.fragment,
        )
    )
    return rebuilt


def defang_domain(domain: str) -> str:
    """Idempotently defang a domain name (`example[.]com`)."""
    return refang_text(domain).strip().replace(".", "[.]")


def defang_ip(ip_str: str) -> str:
    """Idempotently defang an IPv4 (`198[.]51[.]100[.]1`) or IPv6 (`2001[:]db8[:][:]1`) address."""
    canonical = refang_text(ip_str).strip()
    if ":" in canonical:
        return canonical.replace(":", "[:]").replace(".", "[.]")
    return canonical.replace(".", "[.]")


def defang_email(address: str) -> str:
    """Idempotently defang an email address (`user[@]example[.]com`)."""
    canonical = refang_text(address).strip()
    if "@" not in canonical:
        return canonical.replace(".", "[.]")
    local, _, domain = canonical.rpartition("@")
    return f"{local}[@]{domain.replace('.', '[.]')}"


def normalize_domain(raw_domain: str) -> tuple[str, bool] | None:
    """Normalize a domain (including Unicode IDNs / punycode) to `(ascii_domain, is_punycode)`.

    Returns None if `raw_domain` is an IP literal or syntactically invalid.
    """
    cleaned = refang_text(raw_domain).strip().strip(".").lower()
    if not cleaned or cleaned.startswith("[") or ":" in cleaned:
        return None

    # Reject raw IPv4 literals
    if _parse_ip_object(cleaned) is not None:
        return None

    raw_labels = cleaned.split(".")
    if len(raw_labels) < 2 or any(not lbl for lbl in raw_labels):
        return None

    ascii_labels: list[str] = []
    for label in raw_labels:
        if label.isascii():
            ascii_lbl = label
        else:
            try:
                ascii_lbl = label.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return None
        if not _ASCII_LABEL_RE.match(ascii_lbl):
            return None
        ascii_labels.append(ascii_lbl)

    if not _TLD_LABEL_RE.match(ascii_labels[-1]):
        return None

    is_punycode = any(lbl.startswith("xn--") for lbl in ascii_labels)
    return ".".join(ascii_labels), is_punycode


def is_punycode_domain(domain: str) -> bool:
    """Return True if a domain contains any `xn--` punycode/IDN label."""
    norm = normalize_domain(domain)
    return norm[1] if norm is not None else False


def classify_ip(raw_ip: str, *, source: str = "received") -> ExtractedIP | None:
    """Validate an IPv4 or IPv6 literal and classify whether it is publicly routable."""
    cleaned = refang_text(raw_ip).strip().strip("[]")
    if cleaned.lower().startswith("ipv6:"):
        cleaned = cleaned[5:]
    ip_obj = _parse_ip_object(cleaned)
    if ip_obj is None:
        return None

    is_routable, reason = _routability_status(ip_obj)
    return ExtractedIP(
        ip=str(ip_obj),
        version=ip_obj.version,
        is_routable=is_routable,
        reason_non_routable=reason,
        source=source,
    )


def extract_urls_from_text(text: str, *, source: str = "plain") -> list[ExtractedLink]:
    """Extract and normalize HTTP/HTTPS/FTP URLs (including already-defanged URLs) from text."""
    refanged = refang_text(text)
    links: list[ExtractedLink] = []
    for match in _URL_IN_TEXT_RE.finditer(refanged):
        raw_candidate = _strip_trailing_url_punctuation(match.group(0))
        parsed_link = _build_extracted_link(raw_candidate, anchor_text=None, source=source)
        if parsed_link is not None:
            links.append(parsed_link)
    return links


def extract_ips_from_text(text: str, *, source: str = "body") -> list[ExtractedIP]:
    """Extract standalone IPv4 and IPv6 addresses (including defanged ones) from body text."""
    refanged = refang_text(text)
    extracted: list[ExtractedIP] = []
    seen: set[str] = set()

    for match in _IPV4_CANDIDATE_RE.finditer(refanged):
        ip_item = classify_ip(match.group(0), source=source)
        if ip_item is not None and ip_item.ip not in seen:
            seen.add(ip_item.ip)
            extracted.append(ip_item)

    for match in _IPV6_CANDIDATE_RE.finditer(refanged):
        ip_item = classify_ip(match.group(0), source=source)
        if ip_item is not None and ip_item.ip not in seen:
            seen.add(ip_item.ip)
            extracted.append(ip_item)

    return extracted


class _HTMLIOCParser(HTMLParser):
    """Stdlib HTML parser extracting href/src/action URLs, anchor text, and visible text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.raw_links: list[tuple[str, str | None]] = []
        self.inline_png_data_uris: list[bytes] = []
        self.visible_chunks: list[str] = []
        self._active_anchor_href: str | None = None
        self._active_anchor_text: list[str] = []
        self._ignored_tag_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"script", "style"}:
            self._ignored_tag_depth += 1
            return

        attr_map = {k.lower(): v for k, v in attrs if k}
        if tag_lower == "a":
            # Flush unclosed previous anchor if malformed HTML nested `<a>` tags
            if self._active_anchor_href is not None:
                self._finalize_anchor()
            href = attr_map.get("href")
            if href:
                self._active_anchor_href = href
                self._active_anchor_text = []
        elif tag_lower in {"area"} and attr_map.get("href"):
            self.raw_links.append((attr_map["href"] or "", None))
        elif tag_lower == "form" and attr_map.get("action"):
            self.raw_links.append((attr_map["action"] or "", None))
        elif tag_lower in {"iframe", "img"} and attr_map.get("src"):
            raw_src = attr_map["src"] or ""
            if (
                tag_lower == "img"
                and len(self.inline_png_data_uris) < MAX_QR_IMAGES_PER_EMAIL
                and raw_src.lstrip().lower().startswith("data:image/png;base64,")
            ):
                b64_payload = raw_src.lstrip().split(",", 1)[1].strip()
                max_b64_chars = (MAX_QR_IMAGE_BYTES * 4 // 3) + 128
                if 0 < len(b64_payload) <= max_b64_chars:
                    try:
                        decoded_png = base64.b64decode(b64_payload, validate=False)
                        if len(decoded_png) <= MAX_QR_IMAGE_BYTES:
                            self.inline_png_data_uris.append(decoded_png)
                    except Exception:
                        pass
            else:
                self.raw_links.append((raw_src, None))

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"script", "style"} and self._ignored_tag_depth > 0:
            self._ignored_tag_depth -= 1
            return
        if tag_lower == "a" and self._active_anchor_href is not None:
            self._finalize_anchor()

    def handle_data(self, data: str) -> None:
        if self._ignored_tag_depth > 0:
            return
        if self._active_anchor_href is not None:
            self._active_anchor_text.append(data)
        else:
            self.visible_chunks.append(data)

    def close(self) -> None:
        if self._active_anchor_href is not None:
            self._finalize_anchor()
        super().close()

    def _finalize_anchor(self) -> None:
        href = self._active_anchor_href or ""
        visible = " ".join("".join(self._active_anchor_text).split()).strip()
        self.raw_links.append((href, visible or None))
        self._active_anchor_href = None
        self._active_anchor_text = []


def _extract_from_html(html_body: str) -> tuple[list[ExtractedLink], str]:
    """Parse HTML body to extract structured links (with mismatch checks) and visible text."""
    parser = _HTMLIOCParser()
    try:
        parser.feed(html_body)
        parser.close()
    except Exception:
        # HTMLParser in Python 3.11+ rarely raises, but guard against hostile markup
        pass

    links: list[ExtractedLink] = []
    for raw_href, anchor_text in parser.raw_links:
        refanged_href = refang_text(raw_href.strip())
        link = _build_extracted_link(refanged_href, anchor_text=anchor_text, source="html")
        if link is not None:
            links.append(link)

    for png_bytes in parser.inline_png_data_uris:
        for qr_text in decode_qr_png_bytes(png_bytes):
            links.extend(extract_urls_from_text(qr_text, source="qr:inline-data-uri"))

    visible_text = " ".join(parser.visible_chunks)
    return links, visible_text


def _build_extracted_link(
    raw_url: str,
    *,
    anchor_text: str | None,
    source: str,
) -> ExtractedLink | None:
    """Validate, normalize, and inspect a candidate URL and optional visible anchor text."""
    cleaned = raw_url.strip()
    if not cleaned:
        return None

    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return None

    scheme = parts.scheme.lower()
    if scheme not in SUPPORTED_URL_SCHEMES:
        return None

    raw_hostname = parts.hostname
    if not raw_hostname:
        return None

    # Normalize host as either canonical IPv4/IPv6 or IDNA ASCII domain
    ip_item = classify_ip(raw_hostname, source="url")
    is_punycode = False
    if ip_item is not None:
        normalized_host = ip_item.ip
        netloc_host = f"[{normalized_host}]" if ip_item.version == 6 else normalized_host
    else:
        domain_norm = normalize_domain(raw_hostname)
        if domain_norm is None:
            return None
        normalized_host, is_punycode = domain_norm
        netloc_host = normalized_host

    # Safely extract port (ignoring malformed ports like `:abc`)
    try:
        port = parts.port
    except ValueError:
        return None
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    userinfo = ""
    if parts.username is not None:
        userinfo = parts.username
        if parts.password is not None:
            userinfo = f"{userinfo}:{parts.password}"
        userinfo = f"{userinfo}@"

    port_suffix = f":{port}" if port is not None else ""
    normalized_netloc = f"{userinfo}{netloc_host}{port_suffix}"
    normalized_url = urlunsplit(
        SplitResult(
            scheme=scheme,
            netloc=normalized_netloc,
            path=parts.path,
            query=parts.query,
            fragment=parts.fragment,
        )
    )

    anchor_domain: str | None = None
    has_mismatch = False
    if anchor_text:
        anchor_domain = _extract_claimed_domain_from_anchor_text(anchor_text)
        if anchor_domain is not None:
            has_mismatch = _domains_mismatch(anchor_domain, normalized_host)

    return ExtractedLink(
        url=normalized_url,
        domain=normalized_host,
        scheme=scheme,
        anchor_text=anchor_text,
        anchor_domain=anchor_domain,
        has_domain_mismatch=has_mismatch,
        is_punycode=is_punycode,
        source=source,
    )


def _extract_claimed_domain_from_anchor_text(anchor_text: str) -> str | None:
    """Determine whether visible link text displays a URL or domain name to the user."""
    refanged = refang_text(anchor_text).strip()
    if not refanged:
        return None

    # Case 1: Visible text contains an explicit http(s)/ftp URL
    url_match = _URL_IN_TEXT_RE.search(refanged)
    if url_match:
        candidate_url = _strip_trailing_url_punctuation(url_match.group(0))
        try:
            split = urlsplit(candidate_url)
        except ValueError:
            split = None
        if split and split.hostname:
            ip_item = classify_ip(split.hostname, source="url")
            if ip_item is not None:
                return ip_item.ip
            dom = normalize_domain(split.hostname)
            if dom is not None:
                return dom[0]

    # Case 2: Visible text contains a bare domain or `domain/path` token (single- or multi-word),
    # skipping email addresses (`@`) and bare document/code filenames (`Q4_Statement.pdf`).
    raw_tokens = refanged.split()
    is_multi_word = len(raw_tokens) > 1
    for raw_token in raw_tokens:
        trimmed = raw_token.strip("<>()[]{}'\".,;:!?")
        if not trimmed or "@" in trimmed:
            continue

        first_path_seg = trimmed.split("/", 1)[0]
        if ":" in first_path_seg:
            _host_cand, _, port_cand = first_path_seg.partition(":")
            if not port_cand.isdigit():
                continue

        has_path = "/" in trimmed
        host_part = first_path_seg.split("?", 1)[0].split("#", 1)[0]
        host_only = host_part.split(":", 1)[0]

        dom = normalize_domain(host_only)
        if dom is None:
            continue

        domain_name, is_puny = dom
        tld = domain_name.rsplit(".", 1)[-1]
        # Avoid treating bare document names like `Q4_Statement.pdf` as claimed domains
        if not has_path and not domain_name.startswith("www.") and tld in _COMMON_FILE_EXTENSIONS:
            continue
        # In multi-word prose, require a recognized TLD (unless explicit path, `www.`, or punycode)
        if (
            is_multi_word
            and not has_path
            and not domain_name.startswith("www.")
            and not is_puny
            and tld not in RECOGNIZED_BARE_DOMAIN_TLDS
        ):
            continue

        return domain_name

    return None


def _canonical_url_key(url: str) -> str:
    """Build a canonical deduplication key treating bare origins and `/` paths identically."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    canonical_path = parts.path if parts.path else "/"
    return urlunsplit(
        SplitResult(
            scheme=parts.scheme,
            netloc=parts.netloc,
            path=canonical_path,
            query=parts.query,
            fragment=parts.fragment,
        )
    )


def _domains_mismatch(claimed_domain: str, actual_domain: str) -> bool:
    """Compare visible claimed domain vs href target domain (allowing bare <-> www equivalence)."""

    def _strip_www(host: str) -> str:
        return host[4:] if host.startswith("www.") and host.count(".") >= 2 else host

    return _strip_www(claimed_domain.lower()) != _strip_www(actual_domain.lower())


def _strip_trailing_url_punctuation(url: str) -> str:
    """Strip trailing prose punctuation without breaking balanced parentheses or IPv6 brackets."""
    cleaned = url
    while cleaned and cleaned[-1] in _TRAILING_URL_PUNCT:
        if cleaned[-1] == ")" and cleaned.count("(") >= cleaned.count(")"):
            break
        cleaned = cleaned[:-1]
    if cleaned.endswith("]") and "[" not in cleaned:
        cleaned = cleaned[:-1]
    return cleaned


def _extract_attachment_iocs(attachments: tuple[RawAttachment, ...]) -> tuple[AttachmentIOC, ...]:
    """Hash raw attachments in-memory (SHA-256) and extract extension chains."""
    results: list[AttachmentIOC] = []
    seen: set[tuple[str, str]] = set()

    for att in attachments:
        digest = hashlib.sha256(att.payload).hexdigest()
        dedup_key = (digest, att.filename.lower())
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        extensions = _extract_extension_chain(att.filename)
        results.append(
            AttachmentIOC(
                filename=att.filename,
                content_type=att.content_type,
                size_bytes=len(att.payload),
                sha256=digest,
                extensions=extensions,
                original_filename=att.original_filename,
            )
        )
    return tuple(results)


def _extract_extension_chain(filename: str) -> tuple[str, ...]:
    """Extract lowercase `.ext` suffixes from a filename (e.g., `wire.pdf.exe` -> `('.pdf', '.exe')`)."""
    cleaned = filename.strip().rstrip(". ")
    if "." not in cleaned:
        return ()
    parts = cleaned.split(".")[1:]
    exts = [f".{p.lower()}" for p in parts if p and re.match(r"^[a-zA-Z0-9]{1,15}$", p)]
    return tuple(exts)


def _parse_ip_object(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _routability_status(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[bool, str | None]:
    """Return `(is_routable, reason_non_routable)` for IPv4/IPv6 addresses."""
    if ip_obj.is_loopback:
        return False, "loopback"
    if ip_obj.is_link_local:
        return False, "link-local"
    if ip_obj.is_multicast:
        return False, "multicast"
    if ip_obj.is_unspecified:
        return False, "unspecified"

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if any(ip_obj in net for net in _RFC1918_NETWORKS):
            return False, "private (RFC 1918)"
        if any(ip_obj in net for net in _DOCUMENTATION_NETWORKS):
            return False, "documentation (RFC 5737)"
    else:
        if ip_obj in _IPV6_ULA_NETWORK:
            return False, "private (Unique Local IPv6)"
        if any(ip_obj in net for net in _DOCUMENTATION_NETWORKS):
            return False, "documentation (RFC 3849)"

    if ip_obj.is_global:
        return True, None
    return False, "reserved"
