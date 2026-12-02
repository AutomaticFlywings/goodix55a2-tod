#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Verify a 32-byte Goodix 27c6:55a2 PSK (hex file) against the MCU PMK HMAC (0xBB020007).

Evidence:
  - CalculatePmk: Wbdi.dll pskunify.c @ 0x18003d5b0-0x18003d78c
  - PresetPskIsValidR: Wbdi.dll pskunify.c @ 0x18003ed20-0x18003ee44
  - SecHmacSha256: Wbdi.dll seccipher.c @ 0x180006da0-0x180006ef0
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import pathlib
import sys

DEFAULT_PROBE_JSON = pathlib.Path(__file__).resolve().parent / "logs" / "probe-001.json"
DEFAULT_PSK_HEX = pathlib.Path(__file__).resolve().parent / "logs" / "psk.hex"


def calc_realtek_pmk_hmac(psk: bytes) -> bytes:
    if len(psk) != 32:
        raise ValueError(f"Expected 32-byte PSK, got {len(psk)} bytes")
    raw_pmk = b"\x00\x20" + (b"\x00" * 32) + b"\x00\x20" + psk
    pmk_64 = hashlib.sha256(raw_pmk).digest() + (b"\x00" * 32)
    msg = bytes(range(64, 0, -1))
    return hmac.new(pmk_64, msg, hashlib.sha256).digest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--psk-file", type=pathlib.Path, default=DEFAULT_PSK_HEX)
    ap.add_argument("--expect-hmac", type=str, default="")
    args = ap.parse_args()

    expect = args.expect_hmac.strip().lower()
    if not expect and DEFAULT_PROBE_JSON.exists():
        data = json.loads(DEFAULT_PROBE_JSON.read_text(encoding="utf-8"))
        expect = str(data.get("psk_hmac_bb020007_hex", "")).strip().lower()
    if len(expect) != 64:
        print("ERROR: Expected 64-char PMK HMAC hex (run gx_probe.py first or pass --expect-hmac)", file=sys.stderr)
        return 2

    if not args.psk_file.exists():
        print(f"ERROR: PSK file not found: {args.psk_file}", file=sys.stderr)
        return 2

    psk_hex = args.psk_file.read_text(encoding="utf-8").strip()
    psk = bytes.fromhex(psk_hex)
    got = calc_realtek_pmk_hmac(psk).hex()
    if hmac.compare_digest(got, expect):
        print(f"OK: PSK verified! PMK HMAC matches MCU 0xBB020007 ({expect})")
        return 0
    print(f"MISMATCH: computed={got}, expected={expect}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
