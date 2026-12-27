"""Zero-dependency pure-Python ISO/IEC 18004 QR Code Model 2 SVG generator (Byte mode, ECC Level L, V1-V10).

Renders as a self-contained `data:image/svg+xml;base64,...` URI compatible with strict
`img-src 'self' data:` Content-Security-Policy (no external CDN, no JS, no new pip deps).
"""

from __future__ import annotations

import base64

# (version, total_data_bytes, ec_per_block, block_groups) where block_groups = ((count, data_bytes), ...)
_VERSION_SPEC_L: tuple[tuple[int, int, int, tuple[tuple[int, int], ...]], ...] = (
    (1, 19, 7, ((1, 19),)),
    (2, 34, 10, ((1, 34),)),
    (3, 55, 15, ((1, 55),)),
    (4, 80, 20, ((1, 80),)),
    (5, 108, 26, ((1, 108),)),
    (6, 136, 18, ((2, 68),)),
    (7, 156, 20, ((2, 78),)),
    (8, 194, 24, ((2, 97),)),
    (9, 232, 30, ((2, 116),)),
    (10, 274, 18, ((2, 68), (2, 69))),
)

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

_REMAINDER_BITS: dict[int, int] = {
    1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0,
}

# GF(256) exp/log tables using primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        root = _GF_EXP[i]
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, root)
        poly = next_poly
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    rem = [0] * ec_len
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for i in range(ec_len):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _select_version(byte_len: int) -> tuple[int, int, int, tuple[tuple[int, int], ...]]:
    for spec in _VERSION_SPEC_L:
        ver, total_data, _, _ = spec
        len_bits = 8 if ver <= 9 else 16
        # Mode (4 bits) + length (8/16 bits) + payload bits <= total_data * 8
        if 4 + len_bits + byte_len * 8 <= total_data * 8:
            return spec
    raise ValueError(f"QR payload too long for Versions 1-10 ECC-L ({byte_len} bytes)")


def _encode_data_codewords(payload: bytes, ver: int, total_data: int) -> list[int]:
    bits: list[int] = []

    def push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push(0b0100, 4)  # Byte mode indicator
    push(len(payload), 8 if ver <= 9 else 16)
    for b in payload:
        push(b, 8)

    cap_bits = total_data * 8
    term_len = min(4, cap_bits - len(bits))
    push(0, term_len)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = [
        int("".join(str(b) for b in bits[i : i + 8]), 2)
        for i in range(0, len(bits), 8)
    ]
    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < total_data:
        codewords.append(pad_bytes[pad_idx % 2])
        pad_idx += 1
    return codewords


def _build_final_bits(data_cw: list[int], ver: int, ec_len: int, groups: tuple[tuple[int, int], ...]) -> list[int]:
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for count, size in groups:
        for _ in range(count):
            blk = data_cw[offset : offset + size]
            offset += size
            data_blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_len))

    interleaved: list[int] = []
    max_data = max(len(b) for b in data_blocks)
    for i in range(max_data):
        for blk in data_blocks:
            if i < len(blk):
                interleaved.append(blk[i])
    for i in range(ec_len):
        for blk in ec_blocks:
            interleaved.append(blk[i])

    out: list[int] = []
    for cw in interleaved:
        for shift in range(7, -1, -1):
            out.append((cw >> shift) & 1)
    out.extend([0] * _REMAINDER_BITS[ver])
    return out


def _bch_format_bits(mask: int) -> int:
    # ECC Level L indicator is 0b01
    data = (0b01 << 3) | mask
    rem = data << 10
    for bit in range(14, 9, -1):
        if (rem >> bit) & 1:
            rem ^= 0x537 << (bit - 10)
    return ((data << 10) | rem) ^ 0x5412


def _bch_version_bits(ver: int) -> int:
    rem = ver << 12
    for bit in range(17, 11, -1):
        if (rem >> bit) & 1:
            rem ^= 0x1F25 << (bit - 12)
    return (ver << 12) | rem


def _init_matrix(ver: int) -> tuple[list[list[int]], list[list[bool]]]:
    size = 17 + 4 * ver
    grid = [[0] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_fn(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            func[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6)
                        or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                    set_fn(r, c, 1 if dark else 0)
                else:
                    set_fn(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        val = 1 if i % 2 == 0 else 0
        set_fn(6, i, val)
        set_fn(i, 6, val)

    # Alignment patterns
    centers = _ALIGNMENT_CENTERS[ver]
    for r_ctr in centers:
        for c_ctr in centers:
            # Skip positions overlapping the 3 finder patterns
            if (r_ctr < 9 and c_ctr < 9) or (r_ctr < 9 and c_ctr > size - 10) or (r_ctr > size - 10 and c_ctr < 9):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) in (0, 2)
                    set_fn(r_ctr + dr, c_ctr + dc, 1 if dark else 0)

    # Dark module
    set_fn(4 * ver + 9, 8, 1)

    # Reserve format info modules
    for i in range(9):
        if i != 6:
            set_fn(8, i, 0)
            set_fn(i, 8, 0)
    for i in range(8):
        set_fn(8, size - 1 - i, 0)
        if i < 7:
            set_fn(size - 1 - i, 8, 0)

    # Version info (Versions 7+)
    if ver >= 7:
        vbits = _bch_version_bits(ver)
        for i in range(18):
            bit = (vbits >> i) & 1
            a = size - 11 + (i % 3)
            b = i // 3
            set_fn(a, b, bit)
            set_fn(b, a, bit)

    return grid, func


def _apply_format_bits(grid: list[list[int]], mask: int) -> None:
    size = len(grid)
    fmt = _bch_format_bits(mask)
    # Bit 0 is LSB, bit 14 is MSB
    for i in range(6):
        grid[8][i] = (fmt >> (14 - i)) & 1
    grid[8][7] = (fmt >> 8) & 1
    grid[8][8] = (fmt >> 7) & 1
    grid[7][8] = (fmt >> 6) & 1
    for i in range(6):
        grid[5 - i][8] = (fmt >> (5 - i)) & 1

    for i in range(7):
        grid[size - 1 - i][8] = (fmt >> (14 - i)) & 1
    for i in range(8):
        grid[8][size - 8 + i] = (fmt >> (7 - i)) & 1


def _mask_cond(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask == 5:
        return (r * c) % 2 + (r * c) % 3 == 0
    if mask == 6:
        return ((r * c) % 2 + (r * c) % 3) % 2 == 0
    return ((r + c) % 2 + (r * c) % 3) % 2 == 0


def _penalty(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0

    def _run_score(line: list[int]) -> int:
        s = 0
        run_val = line[0]
        run_len = 1
        for v in line[1:]:
            if v == run_val:
                run_len += 1
            else:
                if run_len >= 5:
                    s += run_len - 2
                run_val = v
                run_len = 1
        if run_len >= 5:
            s += run_len - 2
        return s

    for r in range(size):
        score += _run_score(grid[r])
    for c in range(size):
        score += _run_score([grid[r][c] for r in range(size)])

    # 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            total = grid[r][c] + grid[r][c + 1] + grid[r + 1][c] + grid[r + 1][c + 1]
            if total in (0, 4):
                score += 3

    # Finder-like 1:1:3:1:1 patterns
    pat1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    pat2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
    for r in range(size):
        row = grid[r]
        for c in range(size - 10):
            seg = row[c : c + 11]
            if seg == pat1 or seg == pat2:
                score += 40
    for c in range(size):
        col = [grid[r][c] for r in range(size)]
        for r in range(size - 10):
            seg = col[r : r + 11]
            if seg == pat1 or seg == pat2:
                score += 40

    # Dark module ratio
    dark = sum(sum(row) for row in grid)
    pct = (dark * 100) / (size * size)
    k = int(abs(pct - 50) // 5)
    score += k * 10
    return score


def encode_qr_matrix(text: str) -> list[list[int]]:
    """Encode UTF-8 text into a QR Code Model 2 boolean/0-1 matrix (ECC Level L)."""
    payload = text.encode("utf-8")
    ver, total_data, ec_len, groups = _select_version(len(payload))
    data_cw = _encode_data_codewords(payload, ver, total_data)
    bits = _build_final_bits(data_cw, ver, ec_len, groups)

    base_grid, func = _init_matrix(ver)
    size = len(base_grid)

    # Zig-zag bit placement from right to left
    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not func[r][c] and bit_idx < len(bits):
                    base_grid[r][c] = bits[bit_idx]
                    bit_idx += 1
        col -= 2
        upward = not upward

    best_grid: list[list[int]] | None = None
    best_score = 10**12
    for mask in range(8):
        cand = [row[:] for row in base_grid]
        for r in range(size):
            for c in range(size):
                if not func[r][c] and _mask_cond(mask, r, c):
                    cand[r][c] ^= 1
        _apply_format_bits(cand, mask)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_grid = cand
    assert best_grid is not None
    return best_grid


def qr_svg(text: str, *, quiet_zone: int = 4, module_px: int = 6) -> str:
    """Render QR matrix as a crisp black-on-white SVG string."""
    matrix = encode_qr_matrix(text)
    size = len(matrix)
    dim = (size + 2 * quiet_zone) * module_px
    paths: list[str] = []
    for r, row in enumerate(matrix):
        y = (r + quiet_zone) * module_px
        for c, val in enumerate(row):
            if val:
                x = (c + quiet_zone) * module_px
                paths.append(f"M{x},{y}h{module_px}v{module_px}h-{module_px}z")
    d_attr = "".join(paths)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" height="{dim}" '
        f'viewBox="0 0 {dim} {dim}" role="img" aria-label="TOTP Authenticator QR code" '
        f'shape-rendering="crispEdges">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<path d="{d_attr}" fill="#000000"/>'
        f"</svg>"
    )


def qr_svg_data_uri(text: str) -> str:
    """Return a CSP-safe `data:image/svg+xml;base64,...` URI for an `<img>` tag."""
    svg_bytes = qr_svg(text).encode("utf-8")
    return "data:image/svg+xml;base64," + base64.b64encode(svg_bytes).decode("ascii")
