#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Generate cross-check fixtures for driver/tests/test_proto.c from the
hardware-verified Python reference (proto/gf3206.py, proto/goodix_usb.py,
proto/gx_match_eval.py).

All image fixtures are SYNTHETIC (no biometric data is written here).
Usage: python3 tests/gen_fixtures.py [OUT_DIR]
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "proto"))

import gf3206  # noqa: E402
from gx_match_eval import preprocess_frame  # noqa: E402

# goodix_usb imports pyusb at module level; replicate its two pure helpers
# verbatim-equivalent here only if pyusb is unavailable.
try:
    from goodix_usb import encode_cmd_packet  # noqa: E402
except Exception:  # pragma: no cover
    def calc_checksum(init, data, target=0xAA):
        return (target - ((init + sum(data)) & 0xFF)) & 0xFF

    def encode_cmd_packet(cmd, payload=b"", use_checksum=True):
        cmd_len = len(payload) + 1
        init = (cmd + (cmd_len & 0xFF) + ((cmd_len >> 8) & 0xFF)) & 0xFF
        csum = calc_checksum(init, payload) if use_checksum else 0x88
        inner = struct.pack("<BH", cmd, cmd_len) + payload + bytes((csum,))
        n = len(inner)
        return bytes((0xA0, n & 0xFF, n >> 8, (0xA0 + (n & 0xFF) + (n >> 8)) & 0xFF)) + inner

# Synthetic OTP: only bytes 0x16/0x17 feed the tcode/diff derivation
# (_MilanFSerGetTcodeAndDiffFromOtp); fa/05 gives tcode 0x0100, diff 0x0019 and
# the documented config checksum 0x58e5.  No real unit's OTP is shipped.
OTP = bytes(0x16) + bytes((0xFA, 0x05)) + bytes(32 - 0x18)


def u16le(a: np.ndarray) -> bytes:
    return np.ascontiguousarray(a.astype("<u2")).tobytes()


def synth_pair(rng: np.random.Generator, kind: str) -> tuple[np.ndarray, np.ndarray]:
    h, w = gf3206.IMG_HEIGHT, gf3206.IMG_WIDTH
    bg = rng.normal(2647, 25, size=(h, w))
    yy, xx = np.mgrid[0:h, 0:w]
    if kind == "ridges":
        pattern = 330 + 300 * np.sin(0.55 * xx + 0.25 * yy + 0.002 * xx * yy)
        img = bg - pattern + rng.normal(0, 18, size=(h, w))
    elif kind == "partial":
        pattern = np.where(xx < 70, 420 + 350 * np.sin(0.6 * xx - 0.3 * yy), 0)
        img = bg - pattern + rng.normal(0, 22, size=(h, w))
    else:  # "empty": finger absent, img ~ bg (+ positive offsets -> clipped)
        img = bg + rng.normal(4, 10, size=(h, w))
    bg = np.clip(np.rint(bg), 0, 4095).astype(np.uint16)
    img = np.clip(np.rint(img), 0, 4095).astype(np.uint16)
    for a in (bg, img):  # 1-px hardware zero guard border
        a[0, :] = 0
        a[-1, :] = 0
        a[:, 0] = 0
        a[:, -1] = 0
    return bg, img


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent / "fixtures"
    out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(55)

    # Config
    (out / "cfg_default.bin").write_bytes(gf3206.GF3206_DEFAULT_CONFIG)
    cfg, tcode, diff = gf3206.build_gf3206_config(OTP)
    (out / "cfg_patched.bin").write_bytes(cfg)
    (out / "otp.bin").write_bytes(OTP)
    (out / "cfg_meta.txt").write_text(
        f"{tcode:04x} {diff:04x} {struct.unpack_from('<H', cfg, 0xFE)[0]:04x}\n")
    (out / "fdt_init_base.bin").write_bytes(gf3206.GF3206_FDT_INIT_BASE)

    # CRC32 / MPEG-2 with word-swapped tail
    data = rng.integers(0, 256, size=gf3206.RAW_IMAGE_BYTES, dtype=np.uint8).tobytes()
    c = gf3206.crc32_mpeg2(data)
    tail = bytes(((c >> 8) & 0xFF, c & 0xFF, (c >> 24) & 0xFF, (c >> 16) & 0xFF))
    img = data + tail
    ok, calc, exp = gf3206.verify_image_crc32(img)
    assert ok
    (out / "crc_image.bin").write_bytes(img)
    (out / "crc_meta.txt").write_text(f"{calc:08x}\n")

    # Unpack
    (out / "unpack_in.bin").write_bytes(data)
    (out / "unpack_out.bin").write_bytes(u16le(gf3206.unpack_gf3206_image(data)))

    # Preprocess (synthetic)
    for kind in ("ridges", "partial", "empty"):
        bg, im = synth_pair(rng, kind)
        u8 = preprocess_frame(im, bg, crop_border=True, align4=False, dark_ridges=True)
        assert u8.shape == (52, 174)
        (out / f"pre_{kind}_bg.bin").write_bytes(u16le(bg))
        (out / f"pre_{kind}_img.bin").write_bytes(u16le(im))
        (out / f"pre_{kind}_out.bin").write_bytes(u8.tobytes())

    # FDT bases (manual base taken from a structured random sample)
    lines = []
    for _ in range(4):
        manual = rng.integers(0, 0x10000, size=10, dtype=np.uint32).astype("<u2").tobytes()
        down = gf3206.calc_fdt_down_base(manual)
        mask = int(rng.choice([0x03FF, 0x00EF, 0x03FC, 0x0001]))
        for d in (0x19, 0, 1):
            up = gf3206.calc_fdt_up_base(manual, area_mask=mask, diff=d)
            lines.append(f"{manual.hex()} {down.hex()} {mask:04x} {d:04x} {up.hex()}")
    (out / "fdt.txt").write_text("\n".join(lines) + "\n")

    # Command encoding
    vecs = [
        (0xA8, b"\x00\x00"), (0xA2, b"\x05\x14"), (0x82, b"\x00\x00\x00\x04\x00"),
        (0xA6, b"\x00\x00"), (0xD0, b"\x00\x00"), (0x90, cfg), (0xC4, b"\x01\x00"),
        (0x36, b"\x0d\x01" + gf3206.GF3206_FDT_INIT_BASE), (0x20, b"\x01\x00"),
        (0x32, b"\x0c\x01" + bytes(20)), (0x34, b"\x0e\x01" + bytes(20)), (0x70, b"\x14\x00"),
    ]
    (out / "cmds.txt").write_text(
        "\n".join(f"{c:02x} {p.hex() or '-'} {encode_cmd_packet(c, p).hex()}" for c, p in vecs) + "\n")

    # OTP parser edge cases
    otp_lines = []
    for b16, b17 in ((0xFA, 0x05), (0x00, 0xFF), (0x13, 0xEC), (0x9F, 0x60), (0x55, 0x55)):
        o = bytearray(32)
        o[0x16], o[0x17] = b16, b17
        t, d = gf3206.parse_otp_tcode_diff(bytes(o))
        otp_lines.append(f"{b16:02x} {b17:02x} {t:04x} {d:04x}")
    (out / "otp.txt").write_text("\n".join(otp_lines) + "\n")

    print(f"fixtures written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
