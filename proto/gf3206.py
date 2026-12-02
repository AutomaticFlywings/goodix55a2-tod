# SPDX-License-Identifier: LGPL-2.1-or-later
"""GF3206 (Milan-G, chip_id 0x2208) sensor config, OTP, FDT, CRC32, and 12-bit image codec.

Every constant and formula is derived directly from Wbdi.dll (3.1.57.310):
- Chip descriptor & dimensions (54x176, Chip ID 0x2208, stype 2, 20B FDT, 32B OTP): 0x18022e670
- Default 256B GF3206 config blob: 0x18022e6d0 (milang.c GetChipConfig @ 0x180067bf0)
- Config 16-bit checksum (init 0xA5A5, negate sum of 127 uint16_le): 0x1800520d0
- Config section register patcher (auto-updates checksum @ 0xFE..0xFF): 0x180051f80
- OTP tcode & diff extraction: _MilanFSerGetTcodeAndDiffFromOtp @ 0x180061810
- FDT Down base calculator: MilanFSerCalcFdtDownBase -> 0x1800614b0
- FDT Up base calculator: MilanFSerCalcFdtUpBase -> 0x180061520
- Image sample size (0x39C4 = 14788B): milang.c GetImageSampleSize @ 0x180067b73
- Image CRC32 (MPEG-2 poly 0x04C11DB7, word-swapped tail): 0x1800c73d0 & 0x1800c7480
- 12-bit 6-byte -> 4-pixel unpacker & 56->54 row crop: 0x180055c20 & 0x1800562d0 (arg5=0)
- Post-unpack transpose (176, 54) -> (54, 176): 0x1800560eb -> 0x180056da0
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Optional

import numpy as np
from PIL import Image

CHIP_ID_GF3206 = 0x2208
RAW_ROWS = 176
RAW_COLS = 56
ACTIVE_COLS = 54
IMG_HEIGHT = 54   # post-transpose height (Wbdi.dll @ 0x180056da0)
IMG_WIDTH = 176   # post-transpose width (Wbdi.dll @ 0x180056da0)
RAW_IMAGE_BYTES = RAW_ROWS * RAW_COLS * 3 // 2   # 14784 (176 * 84 bytes/row)
TLS_IMAGE_TOTAL_BYTES = RAW_IMAGE_BYTES + 4      # 14788 (0x39C4)
FDT_BASE_BYTES = 20                              # 10 FDT areas * 2B (Wbdi.dll @ 0x18022e6b4)
FDT_DEFAULT_AREA_MASK = 0x03FF                   # 10 active FDT areas

# Exact 256-byte default GF3206 chip config blob (Wbdi.dll @ 0x18022e6d0)
GF3206_DEFAULT_CONFIG = bytes.fromhex(
    "301160712c9d2cc91ce518fd00fd00fd03ba000080ca0006008400beb28600c5"
    "b98800b5ad8a009d958c0000be8e0000c5900000b59200009d940000af960000"
    "bf980000b69a0000a7d2000000d4000000d6000000d800000012000304d00000"
    "00700000007200785674003412200010402a0102002200012024003200800001"
    "045c000001560030485800020032000802660000027c000038820080152a0182"
    "032200012024001400800001045c00000156000c245800050032000802660000"
    "027c000038820080152a0108005c008000540000016200380464001000660000"
    "027c0001382a0108005c0080005200080054000001660000027c00013800bad8"
)
assert len(GF3206_DEFAULT_CONFIG) == 256

# Normalized 20-byte initial FDT base derived from GF3206 sec0 regs 0x0084..0x0096
GF3206_FDT_INIT_BASE = bytes.fromhex("80b280b980ad809580be80c580b5809d80af80bf")
assert len(GF3206_FDT_INIT_BASE) == FDT_BASE_BYTES


def _build_crc32_mpeg2_table() -> list[int]:
    """Wbdi.dll @ 0x1800c7480: MSB-first CRC-32/MPEG-2 (poly 0x04C11DB7)."""
    table: list[int] = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            if c & 0x80000000:
                c = ((c << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                c = (c << 1) & 0xFFFFFFFF
        table.append(c)
    return table


_CRC32_TABLE = _build_crc32_mpeg2_table()


def crc32_mpeg2(data: bytes) -> int:
    """Wbdi.dll @ 0x1800c73f9-0x1800c7437: CRC-32/MPEG-2, init 0xFFFFFFFF, no final XOR."""
    crc = 0xFFFFFFFF
    tbl = _CRC32_TABLE
    for b in data:
        crc = (tbl[((crc >> 24) ^ b) & 0xFF] ^ ((crc << 8) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return crc


def verify_image_crc32(raw_tls_image: bytes) -> tuple[bool, int, int]:
    """Wbdi.dll @ 0x1800c73d0-0x1800c7478: verify trailing 4-byte word-swapped CRC32."""
    if len(raw_tls_image) < 5:
        raise ValueError(f"Image payload too short for CRC32: {len(raw_tls_image)} bytes")
    calc = crc32_mpeg2(raw_tls_image[:-4])
    t = raw_tls_image[-4:]
    # Exact assembly @ 0x1800c7439-0x1800c746d:
    # (t[2] << 24) | (t[3] << 16) | (t[0] << 8) | t[1]
    expected = (t[2] << 24) | (t[3] << 16) | (t[0] << 8) | t[1]
    return (calc == expected, calc, expected)


def calc_config_checksum(cfg: bytes | bytearray) -> int:
    """Wbdi.dll @ 0x1800520d0(cfg, 127): negate(0xA5A5 + sum(uint16_le[0..126]))."""
    if len(cfg) < 256:
        raise ValueError(f"Config must be 256 bytes, got {len(cfg)}")
    acc = 0xA5A5
    for off in range(0, 127 * 2, 2):
        acc = (acc + struct.unpack_from("<H", cfg, off)[0]) & 0xFFFF
    return (-acc) & 0xFFFF


def patch_config_reg(
    cfg: bytearray,
    start: int,
    end: int,
    reg_addr: int,
    new_val: int,
) -> bool:
    """Wbdi.dll @ 0x180051f80: find reg_addr in [start, end), update value & CRC16."""
    off = start
    while off + 4 <= end:
        reg = struct.unpack_from("<H", cfg, off)[0]
        if reg == reg_addr:
            struct.pack_into("<H", cfg, off + 2, new_val & 0xFFFF)
            csum = calc_config_checksum(cfg)
            struct.pack_into("<H", cfg, 0xFE, csum)
            return True
        off += 4
    return False


def parse_otp_tcode_diff(otp: bytes) -> tuple[int, int]:
    """Wbdi.dll _MilanFSerGetTcodeAndDiffFromOtp @ 0x180061810."""
    if len(otp) < 32:
        return (0, 0)
    b16 = otp[0x16]
    b17 = otp[0x17]
    if b16 == 0 or (b16 + b17) != 0xFF:
        return (0, 0)
    tcode = ((b16 >> 4) + 1) << 4
    diff = ((((b16 & 0x0F) + 2) * 100) << 8) // tcode
    diff = (diff // 3) >> 4
    return (tcode & 0xFFFF, diff & 0xFFFF)


def build_gf3206_config(otp: Optional[bytes] = None) -> tuple[bytes, int, int]:
    """Wbdi.dll milang.c GetChipConfig @ 0x180067bf0-0x180067e68."""
    cfg = bytearray(GF3206_DEFAULT_CONFIG)
    struct.pack_into("<H", cfg, 0xFE, calc_config_checksum(cfg))

    tcode, diff = (0, 0)
    if otp is not None:
        tcode, diff = parse_otp_tcode_diff(otp)

    if tcode > 0:
        # _MilanFSerModifyImageTcode @ 0x180062000: reg 0x005C in sec4 [cfg[9], cfg[9]+cfg[10]) = [0xE5, 0xFD)
        img_start = cfg[9]
        img_end = img_start + cfg[10]
        if not patch_config_reg(cfg, img_start, img_end, 0x005C, tcode):
            raise RuntimeError("Failed to patch image tcode (0x005C) in GF3206 config")

    if diff > 0:
        # _MilanFSerModifyFdtDelta @ 0x180061c30: reg 0x0082 in sec2 [cfg[5], cfg[5]+cfg[6]) = [0x9D, 0xC9)
        fdt_start = cfg[5]
        fdt_end = fdt_start + cfg[6]
        val = ((diff << 8) | 0x0080) & 0xFFFF
        if not patch_config_reg(cfg, fdt_start, fdt_end, 0x0082, val):
            raise RuntimeError("Failed to patch FDT delta (0x0082) in GF3206 config")

    return (bytes(cfg), tcode, diff)


def calc_fdt_down_base(manual_base: bytes) -> bytes:
    """Wbdi.dll MilanFSerCalcFdtDownBase -> 0x1800614b0."""
    if len(manual_base) % 2 != 0 or len(manual_base) == 0:
        raise ValueError(f"Invalid FDT manual base length: {len(manual_base)}")
    out = bytearray(len(manual_base))
    for off in range(0, len(manual_base), 2):
        w = struct.unpack_from("<H", manual_base, off)[0]
        val = (((w >> 1) << 8) & 0xFF00) | 0x0080
        struct.pack_into("<H", out, off, val)
    return bytes(out)


def calc_fdt_up_base(
    fdt_base: bytes,
    area_mask: int = FDT_DEFAULT_AREA_MASK,
    diff: int = 0x19,
) -> bytes:
    """Wbdi.dll MilanFSerCalcFdtUpBase -> 0x180061520."""
    if len(fdt_base) % 2 != 0 or len(fdt_base) == 0:
        raise ValueError(f"Invalid FDT base length: {len(fdt_base)}")
    out = bytearray(len(fdt_base))
    delta = diff if diff else 0x15
    for off in range(0, len(fdt_base), 2):
        w = struct.unpack_from("<H", fdt_base, off)[0]
        val = ((((w >> 1) + delta) << 8) & 0xFF00) | 0x0080
        struct.pack_into("<H", out, off, val)

    n_areas = len(fdt_base) // 2
    inactive_val = ((((diff - 2) << 8) & 0xFF00) | 0x0080) if diff else 0x1380
    for k in range(n_areas):
        if ((area_mask >> k) & 1) == 0:
            struct.pack_into("<H", out, k * 2, inactive_val)
    return bytes(out)


def unpack_gf3206_image(packed: bytes) -> np.ndarray:
    """Wbdi.dll @ 0x180055f32 -> 0x18005600a -> 0x1800562d0(arg5=0) + 0x180056da0.

    Unpacks 14784 packed 12-bit bytes (176 rows x 84 bytes/row -> 176 x 56 pixels),
    drops the 2 trailing alignment padding columns ([:, :54] -> 176 x 54), and
    transposes to (54, 176) uint16 matching Wbdi.dll @ 0x180056da0.
    """
    if len(packed) != RAW_IMAGE_BYTES:
        raise ValueError(
            f"Expected {RAW_IMAGE_BYTES} packed GF3206 image bytes, got {len(packed)}"
        )
    arr = np.frombuffer(packed, dtype=np.uint8).reshape(-1, 6).astype(np.uint16)
    p0 = ((arr[:, 0] & 0x0F) << 8) + arr[:, 1]
    p1 = (arr[:, 3] << 4) + (arr[:, 0] >> 4)
    p2 = ((arr[:, 5] & 0x0F) << 8) + arr[:, 2]
    p3 = (arr[:, 4] << 4) + (arr[:, 5] >> 4)
    pixels = np.empty(arr.shape[0] * 4, dtype=np.uint16)
    pixels[0::4] = p0
    pixels[1::4] = p1
    pixels[2::4] = p2
    pixels[3::4] = p3
    img_176x54 = pixels.reshape((RAW_ROWS, RAW_COLS))[:, :ACTIVE_COLS]
    return np.ascontiguousarray(img_176x54.T)  # shape (54, 176)


def image_stats(img: np.ndarray) -> dict:
    """Compute full-frame and active-interior [1:-1, 1:-1] statistics."""
    f = img.astype(np.float64)
    inner = f[1:-1, 1:-1] if (f.shape[0] > 2 and f.shape[1] > 2) else f
    dx = float(np.mean(np.abs(np.diff(inner, axis=1))))
    dy = float(np.mean(np.abs(np.diff(inner, axis=0))))
    return {
        "shape": list(img.shape),
        "min": int(np.min(img)),
        "max": int(np.max(img)),
        "mean": round(float(np.mean(f)), 2),
        "std": round(float(np.std(f)), 2),
        "inner_shape": list(inner.shape),
        "inner_min": int(np.min(inner)),
        "inner_max": int(np.max(inner)),
        "inner_mean": round(float(np.mean(inner)), 2),
        "inner_std": round(float(np.std(inner)), 2),
        "inner_p01": round(float(np.percentile(inner, 1)), 2),
        "inner_p99": round(float(np.percentile(inner, 99)), 2),
        "inner_mean_abs_dx": round(dx, 2),
        "inner_mean_abs_dy": round(dy, 2),
    }


def save_preview_png(
    img_12bit: np.ndarray,
    path: Path,
    bg_12bit: Optional[np.ndarray] = None,
    invert: bool = False,
) -> dict:
    """Normalize 12-bit frame (or background-subtracted frame) to 8-bit PNG.

    Percentile contrast stretch [1, 99] is computed on the active interior [1:-1, 1:-1]
    so the 1-pixel hardware zero guard border does not skew p01 to 0.
    """
    if bg_12bit is not None:
        if invert:
            data = img_12bit.astype(np.float64) - bg_12bit.astype(np.float64)
        else:
            data = bg_12bit.astype(np.float64) - img_12bit.astype(np.float64)
    else:
        data = img_12bit.astype(np.float64)
        if invert:
            data = 4095.0 - data

    roi = data[1:-1, 1:-1] if (data.shape[0] > 2 and data.shape[1] > 2) else data
    lo = float(np.percentile(roi, 1))
    hi = float(np.percentile(roi, 99))
    if hi <= lo:
        lo = float(np.min(roi))
        hi = float(np.max(roi))
    if hi > lo:
        norm = np.clip((data - lo) * 255.0 / (hi - lo), 0.0, 255.0).astype(np.uint8)
    else:
        norm = np.zeros(data.shape, dtype=np.uint8)

    path.parent.mkdir(parents=True, exist_ok=True)
    Image.fromarray(norm, mode="L").save(path)
    inner_norm = norm[1:-1, 1:-1] if (norm.shape[0] > 2 and norm.shape[1] > 2) else norm
    return {
        "path": str(path),
        "shape": list(norm.shape),
        "stretch_lo": round(lo, 2),
        "stretch_hi": round(hi, 2),
        "out_min": int(np.min(norm)),
        "out_max": int(np.max(norm)),
        "out_std": round(float(np.std(norm)), 2),
        "inner_out_std": round(float(np.std(inner_norm)), 2),
    }
