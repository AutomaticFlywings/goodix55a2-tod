#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Read-only hardware probe for Goodix 27c6:55a2.

Strictly read-only: NEVER writes PSK, NEVER writes config, NEVER flashes firmware.
Commands issued (all backed by Wbdi.dll 3.1.57.310):
  1. 0xA8 McuGetFirmwareVersion (mcuimpl.c @ 0x1800a3c58)
  2. 0x82 _FpMcuReadRegister(addr=0x0000, len=4) (milancommon.c MilanGetChipId @ 0x18005800b)
  3. 0xE4 PresetPskReadR (RTSEC, realtek.c @ 0x1800ad4b0, 8B payload) or
          PresetPskReadG (Geneva, geneva.c @ 0x18009a530, 16B payload) for:
       - 0xBB020007 (Realtek PMK HMAC-SHA256, pskunify.c @ 0x18003ee3f) or
         0xBB020001 (Geneva PSK SHA-256, pskunify.c @ 0x18003e7d7)
       - 0xBB010002 (DPAPI-sealed PSK blob, pskunify.c @ 0x18003ebb1 / 0x18003e5ae)
  4. 0xA6 FpMcuGetOtp (fpmcucmd.c @ 0x180054450)
"""

from __future__ import annotations

import datetime
import json
import pathlib
import struct
import sys
from typing import Optional

from goodix_usb import (
    CMD_GET_FW_VER,
    CMD_GET_OTP,
    CMD_PRESET_PSK_READ,
    CMD_READ_REG,
    GoodixUsbTransport,
)

LOGS_DIR = pathlib.Path(__file__).resolve().parent / "logs"
DPAPI_MAGIC = bytes.fromhex("01000000d08c9ddf0115d1118c7a00c04fc297eb")


def read_preset_psk_realtek(dev: GoodixUsbTransport, flag: int) -> tuple[int, bytes, list[str]]:
    """Read a TLV entry via Realtek PresetPskReadR (0xE4).

    Request payload (8B): <II = (flag, 0)
    Response: [status(1B), ret_flag(4B LE), data_len(4B LE), data...]
    Evidence: Wbdi.dll realtek.c PresetPskReadR @ 0x1800ad4b0-0x1800ad902;
              pskunify.c PresetPskReadSpecDataR @ 0x18003f480-0x18003f7ce.
    """
    trace: list[str] = []
    req = struct.pack("<II", flag, 0)
    ack, rep = dev.send_cmd(CMD_PRESET_PSK_READ, req, expect_reply=True)
    trace.append(
        f"0xE4(R) flag=0x{flag:08x} -> "
        f"ack={ack.data.hex() if ack else None} "
        f"rep_cmd={hex(rep.cmd) if rep and rep.cmd is not None else None} "
        f"rep_len={len(rep.data) if rep else 0}"
    )
    if rep is None or len(rep.data) < 1:
        return (-1, b"", trace)
    status = rep.data[0]
    if status != 0 or len(rep.data) < 9:
        trace.append(f"  status={status} raw={rep.data.hex()}")
        return (status if status != 0 else -2, b"", trace)
    ret_flag, ret_len = struct.unpack("<II", rep.data[1:9])
    payload = rep.data[9:9 + ret_len]
    trace.append(
        f"  status={status} ret_flag=0x{ret_flag:08x} ret_len={ret_len} payload_len={len(payload)}"
    )
    return (0, payload, trace)


def read_preset_psk_geneva(dev: GoodixUsbTransport, flag: int, max_len: int = 1024) -> tuple[int, bytes, list[str]]:
    """Read a TLV entry via Geneva PresetPskReadG (0xE4).

    Request payload (16B): <IIII = (chunk_len, offset, flag, 0)
    Response: [status(1B), ret_flag(4B LE), data_len(4B LE), data...]
    Evidence: Wbdi.dll geneva.c PresetPskReadG @ 0x18009a530-0x18009aa6c.
    """
    trace: list[str] = []
    out = bytearray()
    offset = 0
    chunk_size = 0x100
    total_reported: Optional[int] = None

    while offset < max_len:
        req = struct.pack("<IIII", chunk_size, offset, flag, 0)
        ack, rep = dev.send_cmd(CMD_PRESET_PSK_READ, req, expect_reply=True)
        trace.append(
            f"0xE4(G) flag=0x{flag:08x} off={offset} req_len={chunk_size} -> "
            f"ack={ack.data.hex() if ack else None} "
            f"rep_cmd={hex(rep.cmd) if rep and rep.cmd is not None else None} "
            f"rep_len={len(rep.data) if rep else 0}"
        )
        if rep is None or len(rep.data) < 9:
            return (-1, bytes(out), trace)
        status = rep.data[0]
        ret_flag, ret_len = struct.unpack("<II", rep.data[1:9])
        chunk_data = rep.data[9:]
        trace.append(
            f"  status={status} ret_flag=0x{ret_flag:08x} ret_len={ret_len} actual_chunk={len(chunk_data)}"
        )
        if status != 0:
            return (status, bytes(out), trace)

        out.extend(chunk_data)
        if total_reported is None:
            total_reported = ret_len
        if len(chunk_data) == 0 or len(out) >= total_reported:
            break
        offset += len(chunk_data)
        chunk_size = min(0x100, total_reported - len(out))

    if total_reported is not None and len(out) > total_reported:
        out = out[:total_reported]
    return (0, bytes(out), trace)


def parse_dpapi_header(blob: bytes) -> Optional[dict[str, object]]:
    if not blob.startswith(DPAPI_MAGIC) or len(blob) < 48:
        return None
    ver, _prov_guid, mk_ver, mk_guid_raw, flags, desc_len = struct.unpack_from("<I16sI16sII", blob, 0)
    d1, d2, d3 = struct.unpack("<IHH", mk_guid_raw[:8])
    d4 = mk_guid_raw[8:16]
    guid_str = f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[:2].hex()}-{d4[2:].hex()}"
    desc = blob[48:48 + desc_len].decode("utf-16le", errors="replace").rstrip("\x00")
    off = 48 + desc_len
    alg_crypt, alg_crypt_bits, salt_len = struct.unpack_from("<III", blob, off)
    off += 12 + salt_len
    hmac_key_len = struct.unpack_from("<I", blob, off)[0]
    off += 4 + hmac_key_len
    alg_hash, alg_hash_bits = struct.unpack_from("<II", blob, off)
    return {
        "version": ver,
        "masterkey_version": mk_ver,
        "masterkey_guid": guid_str,
        "flags": f"0x{flags:08x}",
        "description": desc,
        "alg_crypt": f"0x{alg_crypt:04x}",
        "alg_crypt_bits": alg_crypt_bits,
        "alg_hash": f"0x{alg_hash:04x}",
        "alg_hash_bits": alg_hash_bits,
    }


def swap16_words(buf: bytes) -> bytes:
    out = bytearray(buf)
    for i in range(0, len(out) - 1, 2):
        out[i], out[i + 1] = out[i + 1], out[i]
    return bytes(out)


def main() -> int:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_lines: list[str] = []

    def log(msg: str) -> None:
        print(msg)
        log_lines.append(msg)

    log(f"=== Goodix 27c6:55a2 Read-Only Probe ({datetime.datetime.now().isoformat()}) ===")
    summary: dict[str, object] = {}

    with GoodixUsbTransport() as dev:
        drained = dev.drain(timeout_ms=100)
        if drained:
            log(f"Drained {len(drained)} stale packet(s): {[d.hex() for d in drained]}")

        # 1. Firmware version (0xA8)
        log("\n[1] McuGetFirmwareVersion (0xA8, payload=0000)")
        ack, rep = dev.send_cmd(CMD_GET_FW_VER, b"\x00\x00", expect_reply=True)
        log(f"  ACK: {ack.data.hex() if ack else None}")
        if rep is not None:
            fw_str = rep.data.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            log(f"  Reply cmd=0x{rep.cmd:02x} len={len(rep.data)} raw={rep.data.hex()}")
            log(f"  Firmware string: {fw_str!r}")
            summary["firmware_version"] = fw_str
            summary["firmware_raw_hex"] = rep.data.hex()

        # 2. Sensor Chip ID via _FpMcuReadRegister(0x0000, 4)
        log("\n[2] MilanGetChipId (0x82, payload=00 0000 0400)")
        try:
            ack, rep = dev.send_cmd(CMD_READ_REG, struct.pack("<BHH", 0, 0x0000, 4), expect_reply=True)
            log(f"  ACK: {ack.data.hex() if ack else None}")
            if rep is not None:
                swapped = swap16_words(rep.data)
                log(f"  Reply cmd=0x{rep.cmd:02x} len={len(rep.data)} raw={rep.data.hex()} swapped16={swapped.hex()}")
                summary["chip_id_raw_hex"] = rep.data.hex()
                summary["chip_id_swapped16_hex"] = swapped.hex()
        except Exception as e:
            log(f"  Chip ID read error (non-fatal): {e}")

        # 3. Preset PSK digest & sealed blob (Realtek vs Geneva)
        is_realtek = "RTSEC" in str(summary.get("firmware_version", "")).upper()
        summary["mcu_platform"] = "realtek" if is_realtek else "geneva"
        log(f"\n[3] Detected MCU platform: {summary['mcu_platform']}")

        if is_realtek:
            log("\n[3a] PresetPskReadR flag=0xBB020007 (Realtek PMK HMAC-SHA256)")
            st, data, trace = read_preset_psk_realtek(dev, 0xBB020007)
            for t in trace:
                log("  " + t)
            log(f"  Result status={st} len={len(data)} hex={data.hex()}")
            if st == 0 and data:
                summary["psk_hmac_bb020007_hex"] = data.hex()

            log("\n[4] PresetPskReadR flag=0xBB010002 (DPAPI-sealed PSK blob)")
            st, data, trace = read_preset_psk_realtek(dev, 0xBB010002)
            for t in trace:
                log("  " + t)
        else:
            log("\n[3a] PresetPskReadG flag=0xBB020001 (Geneva PSK SHA-256)")
            st, data, trace = read_preset_psk_geneva(dev, 0xBB020001, max_len=64)
            for t in trace:
                log("  " + t)
            log(f"  Result status={st} len={len(data)} hex={data.hex()}")
            if st == 0 and data:
                summary["psk_hash_bb020001_hex"] = data.hex()

            log("\n[4] PresetPskReadG flag=0xBB010002 (DPAPI-sealed PSK blob)")
            st, data, trace = read_preset_psk_geneva(dev, 0xBB010002, max_len=2048)
            for t in trace:
                log("  " + t)

        log(f"  Result status={st} len={len(data)} head32={data[:32].hex()}")
        if st == 0 and data:
            blob_path = LOGS_DIR / "psk_sealed.bin"
            blob_path.write_bytes(data)
            log(f"  Saved sealed PSK blob ({len(data)} bytes) -> {blob_path}")
            summary["psk_sealed_len"] = len(data)
            summary["psk_sealed_head32_hex"] = data[:32].hex()
            dpapi_info = parse_dpapi_header(data)
            summary["has_dpapi_magic"] = dpapi_info is not None
            if dpapi_info is not None:
                summary["dpapi"] = dpapi_info
                log(
                    f"  DPAPI Blob: MasterKey GUID={dpapi_info['masterkey_guid']}, "
                    f"flags={dpapi_info['flags']}, desc={dpapi_info['description']!r}, "
                    f"cipher={dpapi_info['alg_crypt']}({dpapi_info['alg_crypt_bits']}b), "
                    f"hash={dpapi_info['alg_hash']}({dpapi_info['alg_hash_bits']}b)"
                )

        # 5. OTP read (0xA6, payload=0000)
        log("\n[5] FpMcuGetOtp (0xA6, payload=0000)")
        try:
            ack, rep = dev.send_cmd(CMD_GET_OTP, b"\x00\x00", expect_reply=True)
            log(f"  ACK: {ack.data.hex() if ack else None}")
            if rep is not None:
                log(f"  Reply cmd=0x{rep.cmd:02x} len={len(rep.data)} raw={rep.data.hex()}")
                summary["otp_hex"] = rep.data.hex()
        except Exception as e:
            log(f"  OTP read error (non-fatal): {e}")

    log_path = LOGS_DIR / "probe-001.txt"
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    (LOGS_DIR / "probe-001.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"\nProbe log written to {log_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
