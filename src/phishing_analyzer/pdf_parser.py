"""Bounded, zero-dependency passive PDF parser for exported emails and suspicious PDFs.

Security Guarantees
-------------------
- **100% static & in-memory**: Uses only Python stdlib (`re`, `zlib`, `email.utils`) without
  executing JavaScript, launching external PDF viewers, or writing temporary files.
- **Strict decompression bounds**: Limits stream count and inflated byte volume (`16 MiB` total)
  to prevent PDF `FlateDecode` decompression bombs.
- **Extracts**:
  1. Clickable `/URI` link annotations (literal `(...)` and `<hex>` strings),
  2. Visible text from literal PDF strings and `/ToUnicode` CMap streams,
  3. Printed email headers (`From`, `Reply-To`, `Return-Path`, `Subject`, `Date`) when a user
     exported an email to PDF,
  4. Active/suspicious PDF dictionary tokens (`/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFile`),
  5. The PDF's own raw payload as a `RawAttachment` so its SHA-256 digest is hashed & reported.
"""

from __future__ import annotations

import email.utils
import re
import zlib

from phishing_analyzer.models import (
    AuthResults,
    AuthTrustStatus,
    EmailAddress,
    ParsedEmail,
    ParsedHeaders,
    RawAttachment,
)

MAX_PDF_STREAMS = 600
MAX_STREAM_INFLATE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_INFLATE_BYTES = 16 * 1024 * 1024

_PDF_MAGIC = b"%PDF-"
_STREAM_RE = re.compile(rb"stream(?:\r\n|\n)(.*?)(?:\r\n|\n)?endstream", re.DOTALL)
_URI_LITERAL_RE = re.compile(rb"/URI\s*\(([^)\\]*(?:\\.[^)\\]*)*)\)")
_URI_HEX_RE = re.compile(rb"/URI\s*<([0-9A-Fa-f\s]+)>")
_LITERAL_STR_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)")
_BFCHAR_BLOCK_RE = re.compile(rb"beginbfchar(.*?)endbfchar", re.DOTALL)
_BFRANGE_BLOCK_RE = re.compile(rb"beginbfrange(.*?)endbfrange", re.DOTALL)
_HEX_PAIR_RE = re.compile(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>")
_HEX_RANGE_RE = re.compile(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>")
_HEX_TEXT_OP_RE = re.compile(rb"<([0-9A-Fa-f]{2,})>\s*(?:Tj|')|\[([^\]]+)\]\s*TJ")
_HEX_TOKEN_IN_TJ_RE = re.compile(rb"<([0-9A-Fa-f]{2,})>")
_PNG_SIG = b"\x89PNG\r\n\x1a\n"

_RISKY_PDF_FEATURES: tuple[tuple[bytes, str], ...] = (
    (b"/JavaScript", "PDF contains /JavaScript dictionary entry"),
    (b"/JS", "PDF contains /JS script action token"),
    (b"/Launch", "PDF contains /Launch external execution action"),
    (b"/EmbeddedFile", "PDF contains /EmbeddedFile attachment stream"),
    (b"/RichMedia", "PDF contains /RichMedia embedded content"),
)

_PRINTED_HEADER_PATTERNS: dict[str, re.Pattern[str]] = {
    "from": re.compile(r"^\s*(?:From|De|المرسل)\s*:\s*(.+)$", re.IGNORECASE),
    "reply_to": re.compile(r"^\s*(?:Reply-To|Répondre à|عنوان الرد)\s*:\s*(.+)$", re.IGNORECASE),
    "return_path": re.compile(r"^\s*Return-Path\s*:\s*(.+)$", re.IGNORECASE),
    "subject": re.compile(r"^\s*(?:Subject|Objet|الموضوع)\s*:\s*(.+)$", re.IGNORECASE),
    "date": re.compile(r"^\s*(?:Date|Sent|التاريخ)\s*:\s*(.+)$", re.IGNORECASE),
}


class PDFValidationError(ValueError):
    """Raised when uploaded bytes are not a valid %PDF- document."""


def parse_pdf_bytes(raw_bytes: bytes, *, source_name: str = "document.pdf") -> ParsedEmail:
    """Safely parse a `.pdf` document in memory into a `ParsedEmail` for triage scoring."""
    leading = raw_bytes.lstrip()
    if not leading.startswith(_PDF_MAGIC):
        raise PDFValidationError(f"File '{source_name}' does not start with %PDF- header")

    anomalies: list[str] = [
        "Analyzed from PDF document (.pdf); raw RFC 5322 MTA headers are not cryptographically verifiable"
    ]
    truncation_reasons: list[str] = []

    for token, desc in _RISKY_PDF_FEATURES:
        if re.search(re.escape(token) + rb"(?![A-Za-z])", raw_bytes):
            anomalies.append(desc)

    # 1. Extract clickable /URI annotations directly from raw PDF objects
    uri_links: list[str] = []
    for m in _URI_LITERAL_RE.finditer(raw_bytes):
        u = _unescape_pdf_literal(m.group(1)).strip()
        if u:
            uri_links.append(u)
    for m in _URI_HEX_RE.finditer(raw_bytes):
        u = _decode_pdf_hex_string(m.group(1)).strip()
        if u:
            uri_links.append(u)

    # 2. Bounded decompression of PDF streams + embedded PNG discovery (for QR extraction)
    inflated_streams: list[bytes] = []
    embedded_pngs: list[RawAttachment] = []
    total_inflated = 0

    for idx, match in enumerate(_STREAM_RE.finditer(raw_bytes)):
        if idx >= MAX_PDF_STREAMS:
            truncation_reasons.append(
                f"PDF stream inspection capped at {MAX_PDF_STREAMS} streams for safety"
            )
            break
        raw_stream = match.group(1)
        if raw_stream.startswith(_PNG_SIG) and len(embedded_pngs) < 5:
            embedded_pngs.append(
                RawAttachment(
                    filename=f"pdf_embedded_{len(embedded_pngs) + 1}.png",
                    content_type="image/png",
                    payload=raw_stream,
                )
            )
            continue

        remaining_budget = MAX_TOTAL_INFLATE_BYTES - total_inflated
        if remaining_budget <= 0:
            truncation_reasons.append("PDF decompressed stream byte limit reached")
            break

        per_stream_cap = min(MAX_STREAM_INFLATE_BYTES, remaining_budget)
        inflated = _try_inflate_stream(raw_stream, max_bytes=per_stream_cap)
        if inflated is not None:
            total_inflated += len(inflated)
            inflated_streams.append(inflated)
            if inflated.startswith(_PNG_SIG) and len(embedded_pngs) < 5:
                embedded_pngs.append(
                    RawAttachment(
                        filename=f"pdf_embedded_{len(embedded_pngs) + 1}.png",
                        content_type="image/png",
                        payload=inflated,
                    )
                )
        else:
            # Uncompressed content stream
            if len(raw_stream) <= per_stream_cap and (b"BT" in raw_stream or b"/URI" in raw_stream):
                inflated_streams.append(raw_stream)

    #Also extract /URI annotations stored inside compressed Object Streams (/ObjStm)
    for stream_data in inflated_streams:
        for m in _URI_LITERAL_RE.finditer(stream_data):
            u = _unescape_pdf_literal(m.group(1)).strip()
            if u:
                uri_links.append(u)
        for m in _URI_HEX_RE.finditer(stream_data):
            u = _decode_pdf_hex_string(m.group(1)).strip()
            if u:
                uri_links.append(u)

    # 3. Build /ToUnicode glyph map across CMap streams and decode text streams
    glyph_map, key_widths = _build_tounicode_map(inflated_streams)
    text_chunks: list[str] = []

    for stream_data in inflated_streams:
        if b"beginbfchar" in stream_data or b"beginbfrange" in stream_data:
            continue
        decoded_chunk = _extract_text_from_content_stream(stream_data, glyph_map, key_widths)
        if decoded_chunk:
            text_chunks.append(decoded_chunk)

    extracted_text = "\n".join(text_chunks)
    if uri_links:
        dedup_uris = list(dict.fromkeys(uri_links))
        extracted_text = extracted_text + "\n" + "\n".join(dedup_uris)

    # 4. Detect printed email headers if the PDF is an exported email message
    from_addr, reply_to, return_path, subject, date_val = _extract_printed_email_headers(
        extracted_text, source_name=source_name
    )

    headers = ParsedHeaders(
        from_addr=from_addr,
        reply_to=reply_to,
        return_path=return_path,
        subject=subject,
        date=date_val,
        message_id=None,
        to_addrs=(),
        received_chain=(),
        auth_results=AuthResults(
            spf="unknown",
            dkim="unknown",
            dmarc="unknown",
            trust_status=AuthTrustStatus.UNVERIFIED,
        ),
        raw_from_headers=(from_addr.raw,) if from_addr else (),
        anomalies=tuple(anomalies),
    )

    pdf_attachment = RawAttachment(
        filename=source_name,
        content_type="application/pdf",
        payload=raw_bytes,
    )

    return ParsedEmail(
        headers=headers,
        plain_body=extracted_text.strip(),
        html_body="",
        attachments=(pdf_attachment, *embedded_pngs),
        is_truncated=bool(truncation_reasons),
        truncation_reasons=tuple(truncation_reasons),
        is_pdf_document=True,
        source_format="pdf",
    )


def _try_inflate_stream(data: bytes, *, max_bytes: int) -> bytes | None:
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            decomp = zlib.decompressobj(wbits)
            out = decomp.decompress(data.strip(), max_bytes + 1)
            if decomp.unconsumed_tail or len(out) > max_bytes:
                return None
            return out
        except zlib.error:
            continue
    return None


def _unescape_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != 0x5C:  # '\'
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            break
        esc = raw[i]
        mapping = {
            ord("n"): 0x0A,
            ord("r"): 0x0D,
            ord("t"): 0x09,
            ord("b"): 0x08,
            ord("f"): 0x0C,
            ord("("): ord("("),
            ord(")"): ord(")"),
            ord("\\"): ord("\\"),
        }
        if esc in mapping:
            out.append(mapping[esc])
            i += 1
        elif 0x30 <= esc <= 0x37:
            oct_digits = bytes([esc])
            i += 1
            for _ in range(2):
                if i < n and 0x30 <= raw[i] <= 0x37:
                    oct_digits += bytes([raw[i]])
                    i += 1
                else:
                    break
            out.append(int(oct_digits, 8) & 0xFF)
        elif esc in (0x0A, 0x0D):
            if esc == 0x0D and i + 1 < n and raw[i + 1] == 0x0A:
                i += 2
            else:
                i += 1
        else:
            out.append(esc)
            i += 1
    return _decode_pdf_bytes_text(bytes(out))


def _decode_pdf_hex_string(hex_bytes: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", hex_bytes)
    if len(cleaned) % 2 == 1:
        cleaned += b"0"
    try:
        raw = bytes.fromhex(cleaned.decode("ascii"))
    except ValueError:
        return ""
    return _decode_pdf_bytes_text(raw)


def _decode_pdf_bytes_text(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        try:
            return raw[2:].decode("utf-16-be", errors="replace")
        except Exception:
            pass
    if raw.startswith(b"\xff\xfe"):
        try:
            return raw[2:].decode("utf-16-le", errors="replace")
        except Exception:
            pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _build_tounicode_map(streams: list[bytes]) -> tuple[dict[bytes, str], tuple[int, ...]]:
    cmap: dict[bytes, str] = {}
    widths: set[int] = set()

    for stream in streams:
        if b"beginbfchar" not in stream and b"beginbfrange" not in stream:
            continue
        for block in _BFCHAR_BLOCK_RE.findall(stream):
            for src_hex, dst_hex in _HEX_PAIR_RE.findall(block):
                src = src_hex.upper()
                if len(src) % 2 == 1:
                    continue
                widths.add(len(src))
                cmap[src] = _hex_to_utf16_str(dst_hex)

        for block in _BFRANGE_BLOCK_RE.findall(stream):
            for start_hex, end_hex, target_hex in _HEX_RANGE_RE.findall(block):
                s_up, e_up = start_hex.upper(), end_hex.upper()
                if len(s_up) != len(e_up) or len(s_up) % 2 == 1:
                    continue
                width = len(s_up)
                widths.add(width)
                start_code = int(s_up, 16)
                end_code = int(e_up, 16)
                if end_code - start_code > 1024:
                    continue
                base_val = int(target_hex, 16)
                target_byte_len = max(2, len(target_hex) // 2)
                for offset in range(end_code - start_code + 1):
                    key = f"{start_code + offset:0{width}X}".encode("ascii")
                    cp_bytes = (base_val + offset).to_bytes(target_byte_len, "big", signed=False)
                    cmap[key] = cp_bytes.decode("utf-16-be", errors="replace")

    sorted_widths = tuple(sorted(widths, reverse=True))
    return cmap, sorted_widths


def _hex_to_utf16_str(dst_hex: bytes) -> str:
    padded = dst_hex if len(dst_hex) % 2 == 0 else (b"0" + dst_hex)
    try:
        raw = bytes.fromhex(padded.decode("ascii"))
    except ValueError:
        return ""
    if len(raw) >= 2 and len(raw) % 2 == 0:
        return raw.decode("utf-16-be", errors="replace")
    return raw.decode("latin-1", errors="replace")


def _extract_text_from_content_stream(
    stream_data: bytes,
    glyph_map: dict[bytes, str],
    key_widths: tuple[int, ...],
) -> str:
    pieces: list[str] = []

    for m in _LITERAL_STR_RE.finditer(stream_data):
        txt = _unescape_pdf_literal(m.group(1))
        if txt and any(ch.isprintable() for ch in txt):
            pieces.append(txt)

    if glyph_map and key_widths:
        hex_runs: list[str] = []
        for op_match in _HEX_TEXT_OP_RE.finditer(stream_data):
            single_hex, tj_array = op_match.group(1), op_match.group(2)
            if single_hex:
                hex_runs.append(_decode_cmap_hex_run(single_hex, glyph_map, key_widths))
            elif tj_array:
                line_chars: list[str] = []
                for sub_hex in _HEX_TOKEN_IN_TJ_RE.findall(tj_array):
                    line_chars.append(_decode_cmap_hex_run(sub_hex, glyph_map, key_widths))
                if line_chars:
                    hex_runs.append("".join(line_chars))
        if hex_runs:
            pieces.append(" ".join(r for r in hex_runs if r))

    return "\n".join(pieces)


def _decode_cmap_hex_run(
    hex_token: bytes,
    glyph_map: dict[bytes, str],
    key_widths: tuple[int, ...],
) -> str:
    upper = re.sub(rb"\s+", b"", hex_token).upper()
    width = key_widths[0]
    for candidate_w in key_widths:
        if len(upper) % candidate_w == 0:
            width = candidate_w
            break
    out: list[str] = []
    for i in range(0, len(upper), width):
        chunk = upper[i : i + width]
        mapped = glyph_map.get(chunk)
        if mapped is not None:
            out.append(mapped)
    return "".join(out)


def _extract_printed_email_headers(
    text: str,
    *,
    source_name: str,
) -> tuple[EmailAddress | None, EmailAddress | None, EmailAddress | None, str, str | None]:
    from_addr: EmailAddress | None = None
    reply_to: EmailAddress | None = None
    return_path: EmailAddress | None = None
    subject: str | None = None
    date_val: str | None = None

    for raw_line in text.splitlines()[:80]:
        line = raw_line.strip()
        if not line:
            continue
        if from_addr is None:
            m = _PRINTED_HEADER_PATTERNS["from"].match(line)
            if m:
                from_addr = _parse_single_email_identity(m.group(1))
                continue
        if reply_to is None:
            m = _PRINTED_HEADER_PATTERNS["reply_to"].match(line)
            if m:
                reply_to = _parse_single_email_identity(m.group(1))
                continue
        if return_path is None:
            m = _PRINTED_HEADER_PATTERNS["return_path"].match(line)
            if m:
                return_path = _parse_single_email_identity(m.group(1))
                continue
        if subject is None:
            m = _PRINTED_HEADER_PATTERNS["subject"].match(line)
            if m:
                subject = m.group(1).strip()[:200]
                continue
        if date_val is None:
            m = _PRINTED_HEADER_PATTERNS["date"].match(line)
            if m:
                date_val = m.group(1).strip()[:120]

    final_subject = subject or f"PDF Document: {source_name}"
    return from_addr, reply_to, return_path, final_subject, date_val


def _parse_single_email_identity(raw_val: str) -> EmailAddress | None:
    pairs = email.utils.getaddresses([raw_val])
    for disp, addr in pairs:
        clean_addr = addr.strip().strip("<>").strip()
        if "@" not in clean_addr:
            continue
        local, _, dom = clean_addr.rpartition("@")
        local_c, dom_c = local.strip().lower(), dom.strip().strip(".").lower()
        if local_c and dom_c:
            return EmailAddress(
                raw=raw_val.strip(),
                display_name=disp.strip(),
                address=f"{local_c}@{dom_c}",
                domain=dom_c,
            )
    return None
