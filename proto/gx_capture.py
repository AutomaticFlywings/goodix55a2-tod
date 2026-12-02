#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Goodix 27c6:55a2 (GF3206 chip_id 0x2208 + Realtek RTSEC) M3 Python hardware prototype.

Supports:
  --bg-only       Non-interactive full init, TLS-PSK handshake, GF3206 config download,
                  0xC4 SetDrvState, FDT manual base read, encrypted background frame capture,
                  CRC32 check, 12-bit unpack (54x176), PNG export, and idle cleanup.
  --single        Interactive single-finger capture (alias for --count 1).
  --count N       Interactive N-frame finger capture loop (FDT Down -> GetImage -> FDT Up).
  --dataset DIR   Guided M3 NBIS evaluation dataset collection (8 enroll + 10 genuine + 10 impostor).

SECURITY:
- Never prints or logs the plaintext PSK from proto/logs/psk.hex.
- Never sends persistent Flash/PSK/FW write commands (enforced unconditionally in goodix_usb.py).
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import numpy as np

from gf3206 import (
    CHIP_ID_GF3206,
    FDT_BASE_BYTES,
    FDT_DEFAULT_AREA_MASK,
    GF3206_FDT_INIT_BASE,
    IMG_HEIGHT,
    IMG_WIDTH,
    RAW_IMAGE_BYTES,
    TLS_IMAGE_TOTAL_BYTES,
    build_gf3206_config,
    calc_fdt_down_base,
    calc_fdt_up_base,
    image_stats,
    save_preview_png,
    unpack_gf3206_image,
    verify_image_crc32,
)
from goodix_tls import GoodixTlsSession, load_psk
from goodix_usb import (
    CMD_DOWNLOAD_CONFIG,
    CMD_FDT_DOWN,
    CMD_FDT_MANUAL,
    CMD_FDT_UP,
    CMD_GET_FW_VER,
    CMD_GET_OTP,
    CMD_IDLE,
    CMD_RESET,
    CMD_SET_DRV_STATE,
    GoodixUsbTransport,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_PSK_PATH = ROOT_DIR / "proto" / "logs" / "psk.hex"
DEFAULT_OUT_DIR = ROOT_DIR / "proto" / "out"
DEFAULT_LOG_DIR = ROOT_DIR / "proto" / "logs"


def _extract_fdt_base(reply_data: bytes, label: str) -> tuple[bytes, int, int]:
    """Wbdi.dll McuParseFdt @ 0x1800a44ef-0x1800a4669: 4B header + 20B GF3206 FDT base."""
    if len(reply_data) >= 4 + FDT_BASE_BYTES:
        irq_status, touch_flag = struct.unpack_from("<HH", reply_data, 0)
        return reply_data[4:4 + FDT_BASE_BYTES], irq_status, touch_flag
    if len(reply_data) == FDT_BASE_BYTES:
        return reply_data, 0, 0
    raise RuntimeError(
        f"Unexpected {label} reply length {len(reply_data)} "
        f"(expected >= {4 + FDT_BASE_BYTES} or {FDT_BASE_BYTES}): {reply_data.hex()}"
    )


def _fmt_ack(ack) -> Optional[dict]:
    if ack is None:
        return None
    return {
        "cmd": f"0x{ack.cmd:02x}" if ack.cmd is not None else None,
        "data_hex": ack.data.hex(),
    }


def init_and_capture_bg(
    transport: GoodixUsbTransport,
    psk: bytes,
    out_dir: Path,
    timeout_ms: int = 5000,
) -> tuple[GoodixTlsSession, np.ndarray, bytes, int, dict]:
    """Run Steps 1-10 (init -> ChipID 0x2208 -> TLS -> GF3206 config -> 0xC4 -> 0x36 -> 0x20 BG)."""
    log: dict = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "sensor": "GF3206",
        "chip_id_expected": f"0x{CHIP_ID_GF3206:04x}",
        "steps": {},
    }

    # 1. USB drain
    drained = transport.drain(timeout_ms=100)
    log["steps"]["drain"] = {"packets": len(drained), "bytes": sum(len(x) for x in drained)}
    print(f"[1/10] USB opened & drained ({len(drained)} stale chunks)")

    # 2. 0xA8 Firmware version (pre-config may report GF3208_RTSEC_APP_* or GF3206_RTSEC_APP_*)
    ack, rep = transport.send_cmd(CMD_GET_FW_VER, b"\x00\x00", allow_runtime=True, timeout_ms=timeout_ms)
    assert rep is not None
    fw_pre = rep.data.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    log["steps"]["fw_version_pre"] = {"ack": _fmt_ack(ack), "fw": fw_pre, "raw_hex": rep.data.hex()}
    print(f"[2/10] Firmware pre-config (0xA8): {fw_pre} (ACK={ack.data.hex() if ack else None})")
    if not fw_pre.startswith(("GF3206_RTSEC_APP_", "GF3208_RTSEC_APP_")):
        raise RuntimeError(f"Unexpected firmware version: {fw_pre!r}")

    # 3. 0xA2 Sensor-only reset (reset_sensor=True, soft_reset_mcu=False, sleep_time=20)
    ack, rep = transport.send_cmd(CMD_RESET, b"\x05\x14", allow_runtime=True, timeout_ms=timeout_ms)
    assert rep is not None
    reset_ok = len(rep.data) >= 1 and rep.data[0] == 0x01
    reset_num = struct.unpack("<H", rep.data[1:3])[0] if len(rep.data) >= 3 else None
    log["steps"]["reset"] = {
        "ack": _fmt_ack(ack),
        "ok": reset_ok,
        "reset_num": reset_num,
        "raw_hex": rep.data.hex(),
    }
    print(f"[3/10] Sensor Reset (0xA2): ok={reset_ok}, number={reset_num}, raw={rep.data.hex()}")
    if not reset_ok:
        raise RuntimeError(f"Sensor reset failed: {rep.data.hex()}")

    # 4. 5-byte 0x82 Read Chip ID reg 0x0000 (4B) + 16-bit word-swap -> uint32_le >> 8 == 0x2208
    raw_cid, swap_cid = transport.read_register(
        0x0000, 4, five_byte=True, word_swap=True, timeout_ms=timeout_ms
    )
    cid_u32 = struct.unpack("<I", swap_cid[:4])[0] if len(swap_cid) >= 4 else 0
    chip_id = cid_u32 >> 8
    log["steps"]["chip_id"] = {
        "raw_hex": raw_cid.hex(),
        "swap_hex": swap_cid.hex(),
        "u32_le": f"0x{cid_u32:08x}",
        "chip_id": f"0x{chip_id:04x}",
    }
    print(
        f"[4/10] Chip ID reg 0x0000 (5B 0x82): raw={raw_cid.hex()} swap={swap_cid.hex()} "
        f"-> chip_id=0x{chip_id:04x} (GF3206)"
    )
    if chip_id != CHIP_ID_GF3206:
        raise RuntimeError(f"Chip ID mismatch: got 0x{chip_id:04x}, expected 0x{CHIP_ID_GF3206:04x} (GF3206)")

    # 5. 0xA6 Read 32B OTP & build OTP-patched 256B GF3206 config
    ack, rep = transport.send_cmd(CMD_GET_OTP, b"\x00\x00", allow_runtime=True, timeout_ms=timeout_ms)
    assert rep is not None
    otp = rep.data
    cfg, tcode, diff = build_gf3206_config(otp)
    cfg_csum = struct.unpack_from("<H", cfg, 0xFE)[0]
    log["steps"]["otp_and_config"] = {
        "ack": _fmt_ack(ack),
        "otp_len": len(otp),
        "otp_hex": otp.hex(),
        "tcode": f"0x{tcode:04x}",
        "diff": f"0x{diff:04x}",
        "config_len": len(cfg),
        "config_checksum": f"0x{cfg_csum:04x}",
    }
    print(
        f"[5/10] OTP (0xA6): {len(otp)}B -> tcode=0x{tcode:04x}, diff=0x{diff:04x}, "
        f"GF3206 cfg_csum=0x{cfg_csum:04x}"
    )

    # 6. TLS 1.2 PSK Handshake (0xD0 + 0xB0 records)
    tls = GoodixTlsSession(transport, psk)
    tls_info = tls.handshake(timeout_ms=timeout_ms)
    log["steps"]["tls_handshake"] = tls_info
    print(
        f"[6/10] TLS Handshake (0xD0): {tls_info['version']} / {tls_info['cipher']} "
        f"(identity={tls_info['peer_identity']}, rx={tls_info['rx_packets']}, tx={tls_info['tx_packets']})"
    )

    # 7. 0x90 Download 256B OTP-patched GF3206 config + re-query 0xA8
    ack, rep = transport.send_cmd(CMD_DOWNLOAD_CONFIG, cfg, allow_runtime=True, timeout_ms=timeout_ms)
    assert rep is not None
    cfg_ok = len(rep.data) >= 1 and rep.data[0] == 0x01
    ack_fw2, rep_fw2 = transport.send_cmd(CMD_GET_FW_VER, b"\x00\x00", allow_runtime=True, timeout_ms=timeout_ms)
    assert rep_fw2 is not None
    fw_post = rep_fw2.data.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    log["steps"]["download_config"] = {
        "ack": _fmt_ack(ack),
        "ok": cfg_ok,
        "reply_hex": rep.data.hex(),
        "fw_post_ack": _fmt_ack(ack_fw2),
        "fw_post": fw_post,
    }
    print(
        f"[7/10] Download GF3206 Config (0x90): ok={cfg_ok}, reply={rep.data.hex()} "
        f"-> post-0x90 FW={fw_post} (ACK={ack_fw2.data.hex() if ack_fw2 else None})"
    )
    if not cfg_ok:
        raise RuntimeError(f"GF3206 config download (0x90) failed: reply={rep.data.hex()}")
    if not fw_post.startswith("GF3206_RTSEC_APP_"):
        raise RuntimeError(f"Expected GF3206_RTSEC_APP_* after 0x90, got {fw_post!r}")

    # 8. 0xC4 McuSetDrvState(1) (Wbdi.dll Start() @ 0x180085561, global 0x180226800=1)
    ack_drv, _ = transport.send_cmd(
        CMD_SET_DRV_STATE, b"\x01\x00", expect_reply=False, allow_runtime=True, timeout_ms=timeout_ms
    )
    log["steps"]["set_drv_state"] = {"ack": _fmt_ack(ack_drv)}
    print(f"[8/10] SetDrvState(1) (0xC4): ACK={ack_drv.data.hex() if ack_drv else None}")

    # 9. 0x36 FDT Manual Base (22-byte request: 0x0d 0x01 + 20B GF3206 base; 24B reply)
    fdt_req_payload = b"\x0d\x01" + GF3206_FDT_INIT_BASE
    ack, rep = transport.send_cmd(CMD_FDT_MANUAL, fdt_req_payload, allow_runtime=True, timeout_ms=timeout_ms)
    assert rep is not None
    manual_base, fdt_irq, fdt_touch_flag = _extract_fdt_base(rep.data, "0x36 FDT_MANUAL")
    if all(b == 0 for b in manual_base):
        raise RuntimeError(f"0x36 FDT Manual returned all-zero base: {rep.data.hex()}")
    fdt_down_base = calc_fdt_down_base(manual_base)
    log["steps"]["fdt_manual"] = {
        "ack": _fmt_ack(ack),
        "raw_len": len(rep.data),
        "raw_hex": rep.data.hex(),
        "irq_status": f"0x{fdt_irq:04x}",
        "touch_flag": f"0x{fdt_touch_flag:04x}",
        "manual_base_hex": manual_base.hex(),
        "fdt_down_base_hex": fdt_down_base.hex(),
    }
    print(
        f"[9/10] FDT Manual Base (0x36): len={len(rep.data)}B, irq=0x{fdt_irq:04x}, "
        f"touch=0x{fdt_touch_flag:04x}, base={manual_base.hex()}"
    )

    # 10. 0x20 Encrypted background calibration frame over TLS 0xB2 (14788B)
    raw_tls, pkt_meta = tls.get_encrypted_image(expected_len=TLS_IMAGE_TOTAL_BYTES, timeout_ms=timeout_ms)
    crc_ok, crc_calc, crc_exp = verify_image_crc32(raw_tls) if len(raw_tls) >= 5 else (False, 0, 0)
    log["steps"]["bg_capture"] = {
        "tls_packets": pkt_meta,
        "decrypted_len": len(raw_tls),
        "expected_len": TLS_IMAGE_TOTAL_BYTES,
        "crc32_ok": crc_ok,
        "crc32_calc": f"0x{crc_calc:08x}",
        "crc32_expected": f"0x{crc_exp:08x}",
        "tail4_hex": raw_tls[-4:].hex() if len(raw_tls) >= 4 else raw_tls.hex(),
    }
    print(
        f"[10/10] BG GetImage (0x20): decrypted={len(raw_tls)}B (expected {TLS_IMAGE_TOTAL_BYTES}B), "
        f"CRC32={'PASS' if crc_ok else 'FAIL'} (calc=0x{crc_calc:08x}, exp=0x{crc_exp:08x})"
    )
    if len(raw_tls) != TLS_IMAGE_TOTAL_BYTES:
        raise RuntimeError(
            f"Unexpected decrypted image length: got {len(raw_tls)}, expected {TLS_IMAGE_TOTAL_BYTES}"
        )
    if not crc_ok:
        raise RuntimeError(
            f"Image CRC32 mismatch: calc=0x{crc_calc:08x}, expected=0x{crc_exp:08x}, tail={raw_tls[-4:].hex()}"
        )

    bg_img = unpack_gf3206_image(raw_tls[:RAW_IMAGE_BYTES])
    stats = image_stats(bg_img)
    out_dir.mkdir(parents=True, exist_ok=True)
    npy_path = out_dir / "bg_calib.npy"
    png_path = out_dir / "bg_calib.png"
    np.save(npy_path, bg_img)
    png_info = save_preview_png(bg_img, png_path)
    log["steps"]["bg_image"] = {
        "stats": stats,
        "npy_path": str(npy_path),
        "png": png_info,
    }
    print(
        f"        BG stats ({IMG_HEIGHT}x{IMG_WIDTH}, interior {stats['inner_shape']}): "
        f"inner_min={stats['inner_min']}, inner_max={stats['inner_max']}, "
        f"inner_mean={stats['inner_mean']}, inner_std={stats['inner_std']}, "
        f"dx={stats['inner_mean_abs_dx']}, dy={stats['inner_mean_abs_dy']}"
    )
    print(f"        Saved: {png_path} and {npy_path}")

    return tls, bg_img, manual_base, diff, log


def capture_one_finger(
    transport: GoodixUsbTransport,
    tls: GoodixTlsSession,
    bg_img: np.ndarray,
    manual_base: bytes,
    diff: int,
    out_dir: Path,
    stem: str,
    label: str,
    save_inv: bool = False,
    wait_timeout_ms: int = 30000,
) -> dict:
    """Wait for FDT Down -> capture encrypted image -> save PNG/npy -> wait for FDT Up."""
    fdt_down_base = calc_fdt_down_base(manual_base)
    print(f"\n>>> {label}: Please press your finger firmly on the sensor...")
    ack_dn, rep_dn = transport.send_cmd(
        CMD_FDT_DOWN,
        b"\x0c\x01" + fdt_down_base,
        expect_reply=True,
        allow_runtime=True,
        timeout_ms=wait_timeout_ms,
    )
    assert rep_dn is not None
    down_base, down_irq, down_touch_flag = _extract_fdt_base(rep_dn.data, "0x32 FDT_DOWN")
    print(
        f"    FDT Down triggered (len={len(rep_dn.data)}B, irq=0x{down_irq:04x}, "
        f"touch_flag=0x{down_touch_flag:04x})"
    )

    t0 = time.monotonic()
    raw_tls, pkt_meta = tls.get_encrypted_image(expected_len=TLS_IMAGE_TOTAL_BYTES, timeout_ms=5000)
    dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
    crc_ok, crc_calc, crc_exp = verify_image_crc32(raw_tls)
    if len(raw_tls) != TLS_IMAGE_TOTAL_BYTES or not crc_ok:
        raise RuntimeError(
            f"Finger image error: len={len(raw_tls)}, crc_ok={crc_ok} "
            f"(calc=0x{crc_calc:08x}, exp=0x{crc_exp:08x})"
        )

    img = unpack_gf3206_image(raw_tls[:RAW_IMAGE_BYTES])
    stats = image_stats(img)
    npy_path = out_dir / f"{stem}.npy"
    raw_png = out_dir / f"{stem}_raw.png"
    sub_png = out_dir / f"{stem}_sub.png"
    np.save(npy_path, img)
    raw_info = save_preview_png(img, raw_png)
    sub_info = save_preview_png(img, sub_png, bg_12bit=bg_img, invert=False)
    inv_info = None
    if save_inv:
        inv_png = out_dir / f"{stem}_sub_inv.png"
        inv_info = save_preview_png(img, inv_png, bg_12bit=bg_img, invert=True)

    diff_inner = (bg_img[1:-1, 1:-1].astype(np.float64) - img[1:-1, 1:-1].astype(np.float64))
    print(
        f"    Captured in {dt_ms} ms (CRC32 PASS) | inner mean={stats['inner_mean']} std={stats['inner_std']} "
        f"| (bg-img) inner mean={np.mean(diff_inner):.1f} std={np.std(diff_inner):.1f}"
    )
    print(f"    Saved: {raw_png.name}, {sub_png.name}" + (f", {stem}_sub_inv.png" if save_inv else ""))

    # Wait for finger lift (FDT Up)
    area_mask = down_touch_flag if down_touch_flag else FDT_DEFAULT_AREA_MASK
    fdt_up_base = calc_fdt_up_base(down_base, area_mask=area_mask, diff=diff)
    print("    Finger captured! Please LIFT your finger...")
    ack_up, rep_up = transport.send_cmd(
        CMD_FDT_UP,
        b"\x0e\x01" + fdt_up_base,
        expect_reply=True,
        allow_runtime=True,
        timeout_ms=wait_timeout_ms,
    )
    assert rep_up is not None
    print(f"    FDT Up detected (len={len(rep_up.data)}B)")

    return {
        "stem": stem,
        "label": label,
        "capture_ms": dt_ms,
        "fdt_down": {
            "ack": _fmt_ack(ack_dn),
            "raw_len": len(rep_dn.data),
            "irq_status": f"0x{down_irq:04x}",
            "touch_flag": f"0x{down_touch_flag:04x}",
            "raw_hex": rep_dn.data.hex(),
        },
        "fdt_up": {
            "ack": _fmt_ack(ack_up),
            "raw_len": len(rep_up.data),
            "raw_hex": rep_up.data.hex(),
        },
        "tls_packets": pkt_meta,
        "crc32_ok": crc_ok,
        "stats": stats,
        "bg_minus_img_inner_mean": round(float(np.mean(diff_inner)), 2),
        "bg_minus_img_inner_std": round(float(np.std(diff_inner)), 2),
        "npy_path": str(npy_path),
        "raw_png": raw_info,
        "sub_png": sub_info,
        "sub_inv_png": inv_info,
    }


def switch_idle_safe(transport: GoodixUsbTransport) -> Optional[dict]:
    """Return sensor to idle mode (0x70 [0x14, 0x00])."""
    try:
        ack, _ = transport.send_cmd(
            CMD_IDLE,
            b"\x14\x00",
            expect_reply=False,
            allow_runtime=True,
            timeout_ms=2000,
        )
        print(f"[Done] Idle mode (0x70): ACK={ack.data.hex() if ack else None}")
        return _fmt_ack(ack)
    except Exception as exc:
        print(f"[Warn] Idle mode (0x70) failed: {exc}", file=sys.stderr)
        return {"error": str(exc)}


def write_bg_logs(log: dict, log_dir: Path) -> tuple[Path, Path]:
    log_dir.mkdir(parents=True, exist_ok=True)
    json_path = log_dir / "bg-001.json"
    txt_path = log_dir / "bg-001.txt"
    json_path.write_text(json.dumps(log, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    s = log["steps"]
    lines = [
        f"Goodix 27c6:55a2 (GF3206 / 0x2208) M3.1 Background Verification ({log['timestamp_utc']})",
        f"Firmware pre (0xA8): {s['fw_version_pre']['fw']} (ACK={s['fw_version_pre']['ack']['data_hex'] if s['fw_version_pre']['ack'] else None})",
        f"Reset (0xA2):        ok={s['reset']['ok']} number={s['reset']['reset_num']} raw={s['reset']['raw_hex']}",
        f"Chip ID (5B 0x82):   raw={s['chip_id']['raw_hex']} swap={s['chip_id']['swap_hex']} -> {s['chip_id']['chip_id']} (GF3206)",
        f"OTP (0xA6):          {s['otp_and_config']['otp_hex']} -> tcode={s['otp_and_config']['tcode']} diff={s['otp_and_config']['diff']}",
        f"TLS Handshake (0xD0): {s['tls_handshake']['version']} {s['tls_handshake']['cipher']} id={s['tls_handshake']['peer_identity']}",
        f"Config (0x90):       ok={s['download_config']['ok']} csum={s['otp_and_config']['config_checksum']} reply={s['download_config']['reply_hex']} -> post-0x90 FW={s['download_config']['fw_post']}",
        f"SetDrvState (0xC4):  ACK={s['set_drv_state']['ack']['data_hex'] if s['set_drv_state']['ack'] else None}",
        f"FDT Manual (0x36):   len={s['fdt_manual']['raw_len']}B irq={s['fdt_manual']['irq_status']} touch={s['fdt_manual']['touch_flag']} base={s['fdt_manual']['manual_base_hex']}",
        f"BG Image (0x20):     len={s['bg_capture']['decrypted_len']}B crc32_ok={s['bg_capture']['crc32_ok']} calc={s['bg_capture']['crc32_calc']} exp={s['bg_capture']['crc32_expected']}",
        f"BG Stats ({IMG_HEIGHT}x{IMG_WIDTH}):  {s['bg_image']['stats']}",
        f"Idle (0x70):         {log.get('idle_ack')}",
    ]
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, txt_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Goodix 27c6:55a2 GF3206/RTSEC Python capture prototype")
    parser.add_argument("--psk", type=Path, default=DEFAULT_PSK_PATH, help="Path to 32B hex PSK file")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_DIR, help="Output directory for PNG/NPY")
    parser.add_argument("--bg-only", action="store_true", help="Non-interactive init + TLS + BG frame check only")
    parser.add_argument("--single", action="store_true", help="Capture 1 finger impression (same as --count 1)")
    parser.add_argument("--count", type=int, default=0, help="Capture N finger impressions")
    parser.add_argument("--debug-orient", action="store_true", help="Also save inverted (img - bg) preview PNGs")
    parser.add_argument("--dataset", type=Path, default=None, help="Collect M3 NBIS dataset (8 enroll + 10 genuine + 10 impostor)")
    parser.add_argument("--wait-timeout-s", type=int, default=30, help="Seconds to wait for finger down/up")
    args = parser.parse_args()

    if not args.bg_only and not args.single and args.count <= 0 and args.dataset is None:
        parser.error("Specify one of --bg-only, --single, --count N, or --dataset DIR")

    psk = load_psk(args.psk)
    out_dir = args.dataset if args.dataset is not None else args.out
    wait_ms = args.wait_timeout_s * 1000

    with GoodixUsbTransport(timeout_ms=5000) as transport:
        tls, bg_img, manual_base, diff, log = init_and_capture_bg(transport, psk, out_dir)
        captures: list[dict] = []
        try:
            if args.bg_only:
                pass
            elif args.dataset is not None:
                groups = [
                    ("enroll", 8, "ENROLL finger (primary finger)"),
                    ("genuine", 10, "GENUINE verify (SAME primary finger)"),
                    ("impostor", 10, "IMPOSTOR verify (DIFFERENT finger)"),
                ]
                for prefix, total, desc in groups:
                    print(f"\n=== Dataset stage: {desc} ({total} impressions) ===")
                    for idx in range(1, total + 1):
                        rec = capture_one_finger(
                            transport,
                            tls,
                            bg_img,
                            manual_base,
                            diff,
                            out_dir,
                            stem=f"{prefix}_{idx:02d}",
                            label=f"[{prefix} {idx}/{total}] {desc}",
                            save_inv=args.debug_orient,
                            wait_timeout_ms=wait_ms,
                        )
                        rec["group"] = prefix
                        captures.append(rec)
            else:
                total = 1 if args.single and args.count <= 0 else args.count
                for idx in range(1, total + 1):
                    rec = capture_one_finger(
                        transport,
                        tls,
                        bg_img,
                        manual_base,
                        diff,
                        out_dir,
                        stem=f"finger_{idx:02d}",
                        label=f"[{idx}/{total}]",
                        save_inv=(idx == 1 or args.debug_orient),
                        wait_timeout_ms=wait_ms,
                    )
                    captures.append(rec)
        finally:
            log["idle_ack"] = switch_idle_safe(transport)

    if args.bg_only:
        jpath, tpath = write_bg_logs(log, DEFAULT_LOG_DIR)
        print(f"Logs written: {jpath} and {tpath}")
    else:
        log["captures"] = captures
        meta_path = out_dir / "capture_meta.json"
        meta_path.write_text(json.dumps(log, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Capture metadata written: {meta_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
