"""Bounded, zero-dependency offline QR code decoder for PNG images (ISO/IEC 18004).

Security & Resource Bounds
--------------------------
- **Strictly local & passive**: Pure Python standard-library (`struct`, `zlib`) in-memory decoding;
  zero network calls, subprocesses, or temporary disk files.
- **Hard input caps**: Rejects PNG inputs larger than `MAX_QR_IMAGE_BYTES` (2 MiB), dimensions
  exceeding `MAX_QR_IMAGE_DIMENSION` (2048 px), pixel counts exceeding `MAX_QR_PIXELS` (4 MP),
  and compressed streams whose inflated scanlines exceed `MAX_DECOMPRESSED_BYTES` (mitigating PNG
  decompression bombs).
- **Standards coverage**: Supports non-interlaced grayscale, RGB, palette, grayscale+alpha, and
  RGBA PNGs across QR Versions 1–10 (`L`, `M`, `Q`, `H`), Masks `0–7`, Numeric / Alphanumeric /
  Byte modes, and GF(256) Reed-Solomon error correction.
"""

from __future__ import annotations

import struct
import zlib

MAX_QR_IMAGE_BYTES = 2 * 1024 * 1024
MAX_QR_IMAGE_DIMENSION = 2048
MAX_QR_PIXELS = 4_194_304
MAX_QR_IMAGES_PER_EMAIL = 10
_MAX_DECOMPRESSED_BYTES = MAX_QR_PIXELS * 4 + MAX_QR_IMAGE_DIMENSION + 64

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_ALPHANUM_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_ECL_FROM_FORMAT_BITS = {0b01: "L", 0b00: "M", 0b11: "Q", 0b10: "H"}

_ALIGNMENT_CENTERS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

# ISO/IEC 18004 Table 9: (version, ecl) -> (ec_cw_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw)
_EC_BLOCK_TABLE: dict[tuple[int, str], tuple[int, int, int, int, int]] = {
    (1, "L"): (7, 1, 19, 0, 0),
    (1, "M"): (10, 1, 16, 0, 0),
    (1, "Q"): (13, 1, 13, 0, 0),
    (1, "H"): (17, 1, 9, 0, 0),
    (2, "L"): (10, 1, 34, 0, 0),
    (2, "M"): (16, 1, 28, 0, 0),
    (2, "Q"): (22, 1, 22, 0, 0),
    (2, "H"): (28, 1, 16, 0, 0),
    (3, "L"): (15, 1, 55, 0, 0),
    (3, "M"): (26, 1, 44, 0, 0),
    (3, "Q"): (18, 2, 17, 0, 0),
    (3, "H"): (22, 2, 13, 0, 0),
    (4, "L"): (20, 1, 80, 0, 0),
    (4, "M"): (18, 2, 32, 0, 0),
    (4, "Q"): (26, 2, 24, 0, 0),
    (4, "H"): (16, 4, 9, 0, 0),
    (5, "L"): (26, 1, 108, 0, 0),
    (5, "M"): (24, 2, 43, 0, 0),
    (5, "Q"): (18, 2, 15, 2, 16),
    (5, "H"): (22, 2, 11, 2, 12),
    (6, "L"): (18, 2, 68, 0, 0),
    (6, "M"): (16, 4, 27, 0, 0),
    (6, "Q"): (24, 4, 19, 0, 0),
    (6, "H"): (28, 4, 15, 0, 0),
    (7, "L"): (20, 2, 78, 0, 0),
    (7, "M"): (18, 4, 31, 0, 0),
    (7, "Q"): (18, 2, 14, 4, 15),
    (7, "H"): (26, 4, 13, 1, 14),
    (8, "L"): (24, 2, 97, 0, 0),
    (8, "M"): (22, 2, 38, 2, 39),
    (8, "Q"): (22, 4, 18, 2, 19),
    (8, "H"): (26, 4, 14, 2, 15),
    (9, "L"): (30, 2, 116, 0, 0),
    (9, "M"): (22, 3, 36, 2, 37),
    (9, "Q"): (20, 4, 16, 4, 17),
    (9, "H"): (24, 4, 12, 4, 13),
    (10, "L"): (18, 2, 68, 2, 69),
    (10, "M"): (26, 4, 43, 1, 44),
    (10, "Q"): (24, 6, 19, 2, 20),
    (10, "H"): (28, 6, 15, 2, 16),
}


def _init_gf256() -> tuple[list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    val = 1
    for i in range(255):
        exp[i] = val
        log[val] = i
        val <<= 1
        if val & 0x100:
            val ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _init_gf256()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_div(a: int, b: int) -> int:
    if a == 0:
        return 0
    return _GF_EXP[(_GF_LOG[a] - _GF_LOG[b]) % 255]


def _encode_format_bits(data5: int) -> int:
    rem = data5 << 10
    for i in range(14, 9, -1):
        if rem & (1 << i):
            rem ^= 0x537 << (i - 10)
    return ((data5 << 10) | rem) ^ 0x5412


_FORMAT_LOOKUP: tuple[tuple[int, int], ...] = tuple(
    (_encode_format_bits(d5), d5) for d5 in range(32)
)


def decode_qr_png_bytes(
    png_bytes: bytes,
    *,
    max_image_bytes: int = MAX_QR_IMAGE_BYTES,
    max_dimension: int = MAX_QR_IMAGE_DIMENSION,
    max_pixels: int = MAX_QR_PIXELS,
) -> list[str]:
    """Decode a QR payload from in-memory PNG bytes, returning `[]` if non-QR or out of bounds."""
    if not png_bytes or len(png_bytes) > max_image_bytes:
        return []
    if not png_bytes.startswith(_PNG_SIGNATURE):
        return []

    dark_grid = _decode_png_to_dark_grid(
        png_bytes,
        max_image_bytes=max_image_bytes,
        max_dimension=max_dimension,
        max_pixels=max_pixels,
    )
    if dark_grid is None:
        return []

    for invert in (False, True):
        grid = (
            [[not cell for cell in row] for row in dark_grid]
            if invert
            else dark_grid
        )
        for matrix in _extract_candidate_qr_matrices(grid):
            decoded = _decode_qr_matrix(matrix)
            if decoded:
                return [decoded]
    return []


def _decode_png_to_dark_grid(
    data: bytes,
    *,
    max_image_bytes: int,
    max_dimension: int,
    max_pixels: int,
) -> list[list[bool]] | None:
    """Safely parse PNG chunks and unfilter scanlines into a boolean dark-pixel grid."""
    pos = 8
    width = height = bit_depth = color_type = -1
    palette: list[tuple[int, int, int]] = []
    trns_bytes = b""
    idat_parts: list[bytes] = []
    idat_total = 0

    while pos + 8 <= len(data):
        length, chunk_type = struct.unpack(">I4s", data[pos : pos + 8])
        pos += 8
        if pos + length + 4 > len(data):
            return None
        chunk_data = data[pos : pos + length]
        pos += length + 4

        if chunk_type == b"IHDR":
            if length < 13:
                return None
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(
                ">IIBBBBB", chunk_data[:13]
            )
            if (
                width < 21
                or height < 21
                or width > max_dimension
                or height > max_dimension
                or width * height > max_pixels
                or comp != 0
                or filt != 0
                or interlace != 0
            ):
                return None
        elif chunk_type == b"PLTE":
            if length % 3 != 0:
                return None
            palette = [
                (chunk_data[i], chunk_data[i + 1], chunk_data[i + 2])
                for i in range(0, length, 3)
            ]
        elif chunk_type == b"tRNS":
            trns_bytes = chunk_data
        elif chunk_type == b"IDAT":
            idat_total += length
            if idat_total > max_image_bytes:
                return None
            idat_parts.append(chunk_data)
        elif chunk_type == b"IEND":
            break

    if width < 21 or height < 21 or not idat_parts:
        return None

    samples_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    samples = samples_map.get(color_type)
    if samples is None:
        return None
    if color_type == 0 and bit_depth not in {1, 2, 4, 8, 16}:
        return None
    if color_type in {2, 4, 6} and bit_depth != 8:
        return None
    if color_type == 3 and (bit_depth not in {1, 2, 4, 8} or not palette):
        return None

    bits_per_pixel = samples * bit_depth
    stride = (width * bits_per_pixel + 7) // 8
    bpp = max(1, (bits_per_pixel + 7) // 8)
    expected_raw_len = height * (1 + stride)
    if expected_raw_len > _MAX_DECOMPRESSED_BYTES:
        return None

    try:
        decomp = zlib.decompressobj()
        raw = decomp.decompress(b"".join(idat_parts), expected_raw_len + 1)
        if decomp.unconsumed_tail or len(raw) < expected_raw_len:
            return None
    except zlib.error:
        return None

    prev_row = bytearray(stride)
    cur_row = bytearray(stride)
    grid: list[list[bool]] = []
    offset = 0

    for _y in range(height):
        ftype = raw[offset]
        scan = raw[offset + 1 : offset + 1 + stride]
        offset += 1 + stride

        if ftype == 0:
            cur_row[:] = scan
        elif ftype == 1:
            for i in range(stride):
                left = cur_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (scan[i] + left) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                cur_row[i] = (scan[i] + prev_row[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = cur_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (scan[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = cur_row[i - bpp] if i >= bpp else 0
                b = prev_row[i]
                c = prev_row[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                cur_row[i] = (scan[i] + pr) & 0xFF
        else:
            return None

        grid.append(
            _scanline_to_dark_bools(
                cur_row, width, color_type, bit_depth, palette, trns_bytes
            )
        )
        prev_row[:] = cur_row

    return grid


def _scanline_to_dark_bools(
    row: bytearray,
    width: int,
    color_type: int,
    bit_depth: int,
    palette: list[tuple[int, int, int]],
    trns_bytes: bytes,
) -> list[bool]:
    out: list[bool] = []
    if color_type == 0:
        if bit_depth == 8:
            transparent_val = struct.unpack(">H", trns_bytes[:2])[0] if len(trns_bytes) >= 2 else -1
            for x in range(width):
                v = row[x]
                out.append(False if v == transparent_val else v < 128)
        elif bit_depth == 16:
            for x in range(width):
                out.append(row[2 * x] < 128)
        else:
            mask = (1 << bit_depth) - 1
            max_v = mask
            for x in range(width):
                bit_idx = x * bit_depth
                byte_val = row[bit_idx >> 3]
                shift = 8 - bit_depth - (bit_idx & 7)
                v = (byte_val >> shift) & mask
                out.append((v * 255) < (128 * max_v))
    elif color_type == 2:
        for x in range(width):
            r, g, b = row[3 * x], row[3 * x + 1], row[3 * x + 2]
            lum = (77 * r + 150 * g + 29 * b) >> 8
            out.append(lum < 128)
    elif color_type == 3:
        mask = (1 << bit_depth) - 1
        for x in range(width):
            if bit_depth == 8:
                idx = row[x]
            else:
                bit_idx = x * bit_depth
                shift = 8 - bit_depth - (bit_idx & 7)
                idx = (row[bit_idx >> 3] >> shift) & mask
            r, g, b = palette[idx] if idx < len(palette) else (255, 255, 255)
            alpha = trns_bytes[idx] if idx < len(trns_bytes) else 255
            lum = (77 * r + 150 * g + 29 * b) >> 8
            blended = (lum * alpha + 255 * (255 - alpha)) // 255
            out.append(blended < 128)
    elif color_type == 4:
        for x in range(width):
            lum, alpha = row[2 * x], row[2 * x + 1]
            blended = (lum * alpha + 255 * (255 - alpha)) // 255
            out.append(blended < 128)
    elif color_type == 6:
        for x in range(width):
            r, g, b, alpha = row[4 * x], row[4 * x + 1], row[4 * x + 2], row[4 * x + 3]
            lum = (77 * r + 150 * g + 29 * b) >> 8
            blended = (lum * alpha + 255 * (255 - alpha)) // 255
            out.append(blended < 128)
    return out


def _extract_candidate_qr_matrices(grid: list[list[bool]]) -> list[list[list[int]]]:
    height = len(grid)
    width = len(grid[0]) if height else 0
    min_r, max_r = height, -1
    min_c, max_c = width, -1

    for r, row in enumerate(grid):
        for c, val in enumerate(row):
            if val:
                if r < min_r:
                    min_r = r
                if r > max_r:
                    max_r = r
                if c < min_c:
                    min_c = c
                if c > max_c:
                    max_c = c

    if max_r < min_r or max_c < min_c:
        return []

    box_h = max_r - min_r + 1
    box_w = max_c - min_c + 1
    if box_h < 21 or box_w < 21:
        return []
    ratio = box_w / box_h
    if ratio < 0.85 or ratio > 1.18:
        return []

    candidates: list[list[list[int]]] = []
    for version in range(1, 11):
        n = 17 + 4 * version
        if box_w < n or box_h < n:
            continue
        mod_w = box_w / n
        mod_h = box_h / n
        if abs(mod_w - mod_h) > max(0.6, 0.12 * mod_w):
            continue

        mat = [
            [
                1
                if grid[min_r + int((r + 0.5) * mod_h)][min_c + int((c + 0.5) * mod_w)]
                else 0
                for c in range(n)
            ]
            for r in range(n)
        ]
        if _matches_finder_patterns(mat, n):
            candidates.append(mat)

    return candidates


def _matches_finder_patterns(mat: list[list[int]], n: int) -> bool:
    mismatches = 0
    for r0, c0 in ((0, 0), (0, n - 7), (n - 7, 0)):
        for dr in range(7):
            for dc in range(7):
                on_outer = dr in (0, 6) or dc in (0, 6)
                on_inner = 2 <= dr <= 4 and 2 <= dc <= 4
                expected = 1 if (on_outer or on_inner) else 0
                if mat[r0 + dr][c0 + dc] != expected:
                    mismatches += 1
                    if mismatches > 6:
                        return False
    return True


def _decode_qr_matrix(mat: list[list[int]]) -> str | None:
    n = len(mat)
    version = (n - 17) // 4
    if version < 1 or version > 10 or 17 + 4 * version != n:
        return None

    fmt_info = _read_format_info(mat, n)
    if fmt_info is None:
        return None
    ecl, mask_id = fmt_info

    is_func = _build_function_mask(version, n)
    raw_bits: list[int] = []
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
                    bit = mat[r][c] ^ (1 if _mask_bit(mask_id, r, c) else 0)
                    raw_bits.append(bit)
        col -= 2
        upward = not upward

    codewords = [
        int("".join("1" if b else "0" for b in raw_bits[i : i + 8]), 2)
        for i in range(0, len(raw_bits) - 7, 8)
    ]

    data_bytes = _deinterleave_and_correct(codewords, version, ecl)
    if data_bytes is None:
        return None

    return _decode_data_segments(data_bytes, version)


def _read_format_info(mat: list[list[int]], n: int) -> tuple[str, int] | None:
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

    best_dist = 99
    best_data5: int | None = None
    for coords in (coords1, coords2):
        bits15 = 0
        for r, c in coords:
            bits15 = (bits15 << 1) | mat[r][c]
        for valid_code, d5 in _FORMAT_LOOKUP:
            dist = (bits15 ^ valid_code).bit_count()
            if dist < best_dist:
                best_dist = dist
                best_data5 = d5

    if best_data5 is None or best_dist > 3:
        return None
    ecl = _ECL_FROM_FORMAT_BITS[(best_data5 >> 3) & 0b11]
    mask_id = best_data5 & 0b111
    return ecl, mask_id


def _build_function_mask(version: int, n: int) -> list[list[bool]]:
    func = [[False] * n for _ in range(n)]
    for r in range(9):
        for c in range(9):
            func[r][c] = True
    for r in range(9):
        for c in range(n - 8, n):
            func[r][c] = True
    for r in range(n - 8, n):
        for c in range(9):
            func[r][c] = True

    for idx in range(n):
        func[6][idx] = True
        func[idx][6] = True

    centers = _ALIGNMENT_CENTERS[version]
    for ar in centers:
        for ac in centers:
            if (ar <= 8 and ac <= 8) or (ar <= 8 and ac >= n - 9) or (ar >= n - 9 and ac <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    func[ar + dr][ac + dc] = True

    if version >= 7:
        for r in range(6):
            for c in range(n - 11, n - 8):
                func[r][c] = True
        for r in range(n - 11, n - 8):
            for c in range(6):
                func[r][c] = True

    return func


def _mask_bit(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask_id == 5:
        return (r * c) % 2 + (r * c) % 3 == 0
    if mask_id == 6:
        return ((r * c) % 2 + (r * c) % 3) % 2 == 0
    return ((r + c) % 2 + (r * c) % 3) % 2 == 0


def _deinterleave_and_correct(
    codewords: list[int], version: int, ecl: str
) -> bytes | None:
    spec = _EC_BLOCK_TABLE.get((version, ecl))
    if spec is None:
        return None
    ec_len, g1_blocks, g1_data, g2_blocks, g2_data = spec
    total_blocks = g1_blocks + g2_blocks
    total_needed = g1_blocks * (g1_data + ec_len) + g2_blocks * (g2_data + ec_len)
    if len(codewords) < total_needed:
        return None

    data_lengths = [g1_data] * g1_blocks + [g2_data] * g2_blocks
    data_blocks: list[list[int]] = [[] for _ in range(total_blocks)]
    ec_blocks: list[list[int]] = [[] for _ in range(total_blocks)]

    idx = 0
    max_data_len = max(data_lengths)
    for col_idx in range(max_data_len):
        for blk_idx in range(total_blocks):
            if col_idx < data_lengths[blk_idx]:
                data_blocks[blk_idx].append(codewords[idx])
                idx += 1

    for _col_idx in range(ec_len):
        for blk_idx in range(total_blocks):
            ec_blocks[blk_idx].append(codewords[idx])
            idx += 1

    corrected_data = bytearray()
    for blk_idx in range(total_blocks):
        full_block = data_blocks[blk_idx] + ec_blocks[blk_idx]
        fixed = _rs_correct_block(full_block, ec_len)
        if fixed is None:
            return None
        corrected_data.extend(fixed[: data_lengths[blk_idx]])

    return bytes(corrected_data)


def _rs_syndromes(msg: list[int], nsym: int) -> list[int]:
    syn = [0] * nsym
    for i in range(nsym):
        acc = 0
        root = _GF_EXP[i]
        for coeff in msg:
            acc = _gf_mul(acc, root) ^ coeff
        syn[i] = acc
    return syn


def _poly_scale(p: list[int], x: int) -> list[int]:
    return [_gf_mul(c, x) for c in p]


def _poly_add(p: list[int], q: list[int]) -> list[int]:
    res = [0] * max(len(p), len(q))
    for i, c in enumerate(p):
        res[i + len(res) - len(p)] ^= c
    for i, c in enumerate(q):
        res[i + len(res) - len(q)] ^= c
    return res


def _poly_eval(p: list[int], x: int) -> int:
    y = p[0]
    for c in p[1:]:
        y = _gf_mul(y, x) ^ c
    return y


def _rs_correct_block(msg_in: list[int], nsym: int) -> list[int] | None:
    msg = list(msg_in)
    syn = _rs_syndromes(msg, nsym)
    if max(syn) == 0:
        return msg

    # Berlekamp-Massey error-locator polynomial (lowest-degree-last convention: [..., 1])
    err_loc = [1]
    old_loc = [1]
    for i in range(nsym):
        delta = syn[i]
        for j in range(1, len(err_loc)):
            delta ^= _gf_mul(err_loc[-(j + 1)], syn[i - j])
        old_loc.append(0)
        if delta != 0:
            if len(old_loc) > len(err_loc):
                new_loc = _poly_scale(old_loc, delta)
                old_loc = _poly_scale(err_loc, _gf_div(1, delta))
                err_loc = new_loc
            err_loc = _poly_add(err_loc, _poly_scale(old_loc, delta))

    num_errs = len(err_loc) - 1
    if num_errs == 0 or num_errs * 2 > nsym:
        return None

    # Chien search for error positions: Lambda(X_k^-1) == 0 where X_k = alpha^(len(msg) - 1 - pos)
    err_pos: list[int] = []
    for pos in range(len(msg)):
        power = len(msg) - 1 - pos
        x_inv = _GF_EXP[(255 - (power % 255)) % 255]
        if _poly_eval(err_loc, x_inv) == 0:
            err_pos.append(pos)
    if len(err_pos) != num_errs:
        return None

    # Error-evaluator polynomial Omega(x) = S(x) * Lambda(x) mod x^nsym, and formal derivative Lambda'(x)
    lam_asc = list(reversed(err_loc))
    omega_asc = [0] * nsym
    for i in range(nsym):
        for j in range(min(i + 1, len(lam_asc))):
            omega_asc[i] ^= _gf_mul(syn[i - j], lam_asc[j])

    deriv_asc = [lam_asc[i] if i % 2 == 1 else 0 for i in range(1, len(lam_asc))]

    # Forney formula for narrow-sense b=0 generator g(x) = prod_{i=0..nsym-1} (x - alpha^i):
    # e_k = X_k * Omega(X_k^-1) / Lambda'(X_k^-1)
    for pos in err_pos:
        power = len(msg) - 1 - pos
        x_k = _GF_EXP[power % 255]
        x_inv = _GF_EXP[(255 - (power % 255)) % 255]
        num = 0
        x_pow = 1
        for coeff in omega_asc:
            num ^= _gf_mul(coeff, x_pow)
            x_pow = _gf_mul(x_pow, x_inv)

        den = 0
        x_pow = 1
        for coeff in deriv_asc:
            den ^= _gf_mul(coeff, x_pow)
            x_pow = _gf_mul(x_pow, x_inv)

        if den == 0:
            return None
        msg[pos] ^= _gf_mul(x_k, _gf_div(num, den))

    if max(_rs_syndromes(msg, nsym)) != 0:
        return None
    return msg


def _decode_data_segments(data: bytes, version: int) -> str | None:
    bits = "".join(f"{b:08b}" for b in data)
    pos = 0
    out_chunks: list[str] = []

    def _read(n_bits: int) -> int | None:
        nonlocal pos
        if pos + n_bits > len(bits):
            return None
        val = int(bits[pos : pos + n_bits], 2)
        pos += n_bits
        return val

    while pos + 4 <= len(bits):
        mode = _read(4)
        if mode is None or mode == 0b0000:
            break
        if mode == 0b0100:  # Byte mode
            cnt_bits = 8 if version <= 9 else 16
            count = _read(cnt_bits)
            if count is None or pos + count * 8 > len(bits):
                return None
            raw = bytes(int(bits[pos + 8 * i : pos + 8 * (i + 1)], 2) for i in range(count))
            pos += count * 8
            try:
                out_chunks.append(raw.decode("utf-8"))
            except UnicodeDecodeError:
                out_chunks.append(raw.decode("latin-1"))
        elif mode == 0b0010:  # Alphanumeric mode
            cnt_bits = 9 if version <= 9 else 11
            count = _read(cnt_bits)
            if count is None:
                return None
            while count >= 2:
                pair = _read(11)
                if pair is None or pair >= 45 * 45:
                    return None
                out_chunks.append(_ALPHANUM_CHARSET[pair // 45] + _ALPHANUM_CHARSET[pair % 45])
                count -= 2
            if count == 1:
                ch_idx = _read(6)
                if ch_idx is None or ch_idx >= 45:
                    return None
                out_chunks.append(_ALPHANUM_CHARSET[ch_idx])
        elif mode == 0b0001:  # Numeric mode
            cnt_bits = 10 if version <= 9 else 12
            count = _read(cnt_bits)
            if count is None:
                return None
            while count >= 3:
                grp = _read(10)
                if grp is None or grp >= 1000:
                    return None
                out_chunks.append(f"{grp:03d}")
                count -= 3
            if count == 2:
                grp = _read(7)
                if grp is None or grp >= 100:
                    return None
                out_chunks.append(f"{grp:02d}")
            elif count == 1:
                grp = _read(4)
                if grp is None or grp >= 10:
                    return None
                out_chunks.append(str(grp))
        elif mode == 0b0111:  # ECI assignment (8-bit indicator)
            if _read(8) is None:
                return None
        else:
            return None

    joined = "".join(out_chunks)
    return joined if joined else None
