"""Unit and end-to-end tests for offline QR code URL extraction (`qr.py` + `extractor.py`)."""

from __future__ import annotations

import base64
import io
import socket
import struct
import urllib.request
import zlib
from pathlib import Path

import pytest

from phishing_analyzer.cli import EXIT_OK, main
from phishing_analyzer.config import ScoringConfig
from phishing_analyzer.extractor import extract_iocs
from phishing_analyzer.models import EnrichmentCompleteness, EnrichmentSummary, Verdict
from phishing_analyzer.parser import parse_eml_bytes
from phishing_analyzer.qr import (
    _EC_BLOCK_TABLE,
    _GF_EXP,
    _build_function_mask,
    _deinterleave_and_correct,
    _encode_format_bits,
    _gf_mul,
    _mask_bit,
    decode_qr_png_bytes,
)
from phishing_analyzer.scoring import score_email


@pytest.fixture(autouse=True)
def forbid_qr_network_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure offline QR extraction performs zero network/DNS calls."""

    def _blocked(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network call attempted during offline QR tests!")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)


def _rs_encode_ec(data: list[int], nsym: int) -> list[int]:
    """Compute ISO/IEC 18004 Reed-Solomon error correction codewords for test fixture synthesis."""
    gen = [1]
    for i in range(nsym):
        nxt = [0] * (len(gen) + 1)
        root = _GF_EXP[i]
        for j, c in enumerate(gen):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, root)
        gen = nxt

    reg = [0] * nsym
    for byte in data:
        factor = byte ^ reg[0]
        reg = reg[1:] + [0]
        for j in range(nsym):
            reg[j] ^= _gf_mul(gen[j + 1], factor)
    return reg


def build_inert_qr_png(
    payload_text: str,
    *,
    version: int = 3,
    ecl: str = "M",
    mask_id: int = 2,
    scale: int = 4,
    quiet: int = 4,
    corrupt_codeword_indices: tuple[int, ...] = (),
) -> bytes:
    """Synthesize a standards-compliant PNG QR code in memory for inert example-domain testing."""
    spec = _EC_BLOCK_TABLE[(version, ecl)]
    ec_len, g1_blocks, g1_data, g2_blocks, g2_data = spec
    assert g1_blocks == 1 and g2_blocks == 0, "Helper targets single-block versions (e.g. V1-M..V3-M)"

    raw_bytes = payload_text.encode("utf-8")
    bits = "0100" + f"{len(raw_bytes):08b}" + "".join(f"{b:08b}" for b in raw_bytes) + "0000"
    while len(bits) % 8 != 0:
        bits += "0"
    data_cw = [int(bits[i : i + 8], 2) for i in range(0, len(bits), 8)]
    assert len(data_cw) <= g1_data
    pad_cycle = (0xEC, 0x11)
    while len(data_cw) < g1_data:
        data_cw.append(pad_cycle[len(data_cw) % 2])

    ec_cw = _rs_encode_ec(data_cw, ec_len)
    all_cw = data_cw + ec_cw
    for bad_idx in corrupt_codeword_indices:
        all_cw[bad_idx] ^= 0xA5

    n = 17 + 4 * version
    mat = [[0] * n for _ in range(n)]
    is_func = _build_function_mask(version, n)

    # Finder patterns
    for r0, c0 in ((0, 0), (0, n - 7), (n - 7, 0)):
        for dr in range(7):
            for dc in range(7):
                if dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    mat[r0 + dr][c0 + dc] = 1

    # Timing patterns & dark module
    for i in range(8, n - 8):
        mat[6][i] = 1 if i % 2 == 0 else 0
        mat[i][6] = 1 if i % 2 == 0 else 0
    mat[4 * version + 9][8] = 1

    # Alignment pattern for V2/V3
    if version >= 2:
        center = 18 if version == 2 else 22
        for dr in range(-2, 3):
            for dc in range(-2, 3):
                if abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0):
                    mat[center + dr][center + dc] = 1
                else:
                    mat[center + dr][center + dc] = 0

    # Format bits
    ecl_bits = {"L": 0b01, "M": 0b00, "Q": 0b11, "H": 0b10}[ecl]
    fmt15 = _encode_format_bits((ecl_bits << 3) | mask_id)
    coords1 = (
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5),
        (8, 7), (8, 8), (7, 8),
        (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    )
    coords2 = (
        (n - 1, 8), (n - 2, 8), (n - 3, 8), (n - 4, 8),
        (n - 5, 8), (n - 6, 8), (n - 7, 8),
        (8, n - 8), (8, n - 7), (8, n - 6), (8, n - 5),
        (8, n - 4), (8, n - 3), (8, n - 2), (8, n - 1),
    )
    for bit_pos in range(15):
        bval = (fmt15 >> (14 - bit_pos)) & 1
        r1, c1 = coords1[bit_pos]
        r2, c2 = coords2[bit_pos]
        mat[r1][c1] = bval
        mat[r2][c2] = bval

    # Place data + EC bits in zigzag with mask
    stream_bits = [int(ch) for cw in all_cw for ch in f"{cw:08b}"]
    bit_idx = 0
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if upward else range(n)
        for r in rows:
            for dc in (0, 1):
                c = col - dc
                if not is_func[r][c]:
                    b = stream_bits[bit_idx] if bit_idx < len(stream_bits) else 0
                    bit_idx += 1
                    mat[r][c] = b ^ (1 if _mask_bit(mask_id, r, c) else 0)
        col -= 2
        upward = not upward

    # Render grayscale 8-bit PNG with quiet zone
    img_dim = (n + 2 * quiet) * scale
    raw_scanlines = bytearray()
    for py in range(img_dim):
        raw_scanlines.append(0)  # Filter 0 (None)
        mr = (py // scale) - quiet
        for px in range(img_dim):
            mc = (px // scale) - quiet
            is_dark = 0 <= mr < n and 0 <= mc < n and mat[mr][mc] == 1
            raw_scanlines.append(0 if is_dark else 255)

    def _chunk(ctype: bytes, cdata: bytes) -> bytes:
        crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        return struct.pack(">I4s", len(cdata), ctype) + cdata + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", img_dim, img_dim, 8, 0, 0, 0, 0)
    idat = zlib.compress(bytes(raw_scanlines), level=9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


class TestISO18004VectorsErrorCorrectionAndBounds:
    """Verify QR Table 9 invariants, ISO/IEC 18004 Annex I vector, RS recovery, and safety bounds."""

    def test_iso18004_table9_codeword_capacities_match_function_masks(self) -> None:
        for version in range(1, 11):
            n = 17 + 4 * version
            func = _build_function_mask(version, n)
            free_modules = sum(1 for r in range(n) for c in range(n) if not func[r][c])
            expected_total_cw = free_modules // 8
            for ecl in ("L", "M", "Q", "H"):
                ec_len, g1_b, g1_d, g2_b, g2_d = _EC_BLOCK_TABLE[(version, ecl)]
                assert g1_b * (g1_d + ec_len) + g2_b * (g2_d + ec_len) == expected_total_cw

    def test_iso18004_annex_i_numeric_vector_and_rs_error_correction(self) -> None:
        # Published ISO/IEC 18004 Annex I Version 1-M vector for "01234567"
        annex_i_data = [16, 32, 12, 86, 97, 128, 236, 17, 236, 17, 236, 17, 236, 17, 236, 17]
        annex_i_ec = [165, 36, 212, 193, 237, 54, 199, 135, 44, 85]
        assert _rs_encode_ec(annex_i_data, 10) == annex_i_ec

        # Corrupt 4 bytes (<= 10 // 2 = 5 max correctable errors) and verify recovery
        damaged = list(annex_i_data + annex_i_ec)
        damaged[0] ^= 0xFF
        damaged[5] ^= 0x77
        damaged[15] ^= 0x33
        damaged[21] ^= 0x99
        recovered = _deinterleave_and_correct(damaged, 1, "M")
        assert recovered == bytes(annex_i_data)

    def test_decodes_inert_fixture_png_even_with_damaged_codewords_and_enforces_bounds(
        self, repo_root: Path
    ) -> None:
        fixture_path = repo_root / "tests" / "fixtures" / "qr_login_example.png"
        assert fixture_path.is_file()
        fixture_bytes = fixture_path.read_bytes()
        assert decode_qr_png_bytes(fixture_bytes) == ["http://qr-login.example.org/signin"]

        # Verify Reed-Solomon recovers when 8 codewords inside V3-M (26 EC -> up to 13 errors) are corrupted
        noisy_png = build_inert_qr_png(
            "https://sso-verify.example.net/auth",
            corrupt_codeword_indices=(0, 3, 7, 12, 19, 25, 40, 55),
        )
        assert decode_qr_png_bytes(noisy_png) == ["https://sso-verify.example.net/auth"]

        # Input bounds: reject oversized byte limit, tight dimension limit, and non-PNG data cleanly
        assert decode_qr_png_bytes(fixture_bytes, max_image_bytes=100) == []
        assert decode_qr_png_bytes(fixture_bytes, max_dimension=64) == []
        assert decode_qr_png_bytes(b"not-a-png-payload") == []


class TestEndToEndQRPhishingExtractionScoringAndDefanging:
    """Verify QR extraction records image source, applies scoring rules, and defangs output."""

    def test_qr_attachment_and_inline_data_uri_extract_score_and_defang(
        self, repo_root: Path, default_scoring_config: ScoringConfig, tmp_path: Path
    ) -> None:
        qr_png = (repo_root / "tests" / "fixtures" / "qr_login_example.png").read_bytes()
        b64_att = base64.b64encode(qr_png)

        raw_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Return-Path: <it@example.com>\r\n"
            b"From: IT Helpdesk <it@example.com>\r\n"
            b"Subject: Scan MFA QR Code\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="qrmix"\r\n\r\n'
            b"--qrmix\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Scan the attached QR code image to re-authenticate.\r\n"
            b"--qrmix\r\n"
            b"Content-Type: image/png\r\n"
            b'Content-Disposition: attachment; filename="scan_to_verify.png"\r\n'
            b"Content-Transfer-Encoding: base64\r\n\r\n"
            + b64_att
            + b"\r\n--qrmix--\r\n"
        )
        eml_path = tmp_path / "quish.eml"
        eml_path.write_bytes(raw_eml)
        env_path = tmp_path / "qr.env"
        env_path.write_text("TRUSTED_AUTHSERV_IDS=mx.corp.example.com\n", encoding="utf-8")

        parsed = parse_eml_bytes(raw_eml, trusted_authserv_ids={"mx.corp.example.com"})
        iocs = extract_iocs(parsed)

        assert len(iocs.urls) == 1
        assert iocs.urls[0].url == "http://qr-login.example.org/signin"
        assert iocs.urls[0].domain == "qr-login.example.org"
        assert iocs.urls[0].source == "qr:scan_to_verify.png"
        assert "qr-login.example.org" in iocs.domains

        # Verify existing URL risk rules apply to QR-extracted destination
        score_res = score_email(
            parsed,
            iocs,
            EnrichmentSummary(completeness=EnrichmentCompleteness.SKIPPED_OFFLINE),
            default_scoring_config,
        )
        assert [r.rule_id for r in score_res.triggered_rules] == ["insecure_http_credential_url"]
        assert score_res.score == 15
        assert score_res.verdict == Verdict.CLEAN

        # Verify CLI report defangs QR destination and records `qr:scan_to_verify.png` source
        out_buf, err_buf = io.StringIO(), io.StringIO()
        code = main(
            [str(eml_path), "--offline", "--env-file", str(env_path)],
            stdout=out_buf,
            stderr=err_buf,
        )
        assert code == EXIT_OK
        report = out_buf.getvalue()
        assert "http://qr-login.example.org/signin" not in report
        assert "`hxxp://qr-login[.]example[.]org/signin`" in report
        assert "`qr:scan_to_verify.png`" in report

        # Verify inline HTML <img src="data:image/png;base64,..."> QR extraction with IP-literal rule
        ip_qr_png = build_inert_qr_png("http://198.51.100.88/login")
        b64_inline = base64.b64encode(ip_qr_png).decode("ascii")
        inline_eml = (
            b"Authentication-Results: mx.corp.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Return-Path: <it@example.com>\r\n"
            b"From: IT Helpdesk <it@example.com>\r\n"
            b"Subject: Inline QR\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            + f'<html><body><img src="data:image/png;base64,{b64_inline}"></body></html>\r\n'.encode("utf-8")
        )
        p_inline = parse_eml_bytes(inline_eml, trusted_authserv_ids={"mx.corp.example.com"})
        iocs_inline = extract_iocs(p_inline)
        assert len(iocs_inline.urls) == 1
        assert iocs_inline.urls[0].url == "http://198.51.100.88/login"
        assert iocs_inline.urls[0].source == "qr:inline-data-uri"

        res_inline = score_email(
            p_inline,
            iocs_inline,
            EnrichmentSummary(completeness=EnrichmentCompleteness.SKIPPED_OFFLINE),
            default_scoring_config,
        )
        assert {r.rule_id for r in res_inline.triggered_rules} == {
            "ip_literal_url",
            "insecure_http_credential_url",
        }
        assert res_inline.score == 40
        assert res_inline.verdict == Verdict.SUSPICIOUS
