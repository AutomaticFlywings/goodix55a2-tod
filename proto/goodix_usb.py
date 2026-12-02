# SPDX-License-Identifier: LGPL-2.1-or-later
"""Goodix 27c6:55a2 USB transport and framing library.

All constants and framing rules are derived from Wbdi.dll (3.1.57.310):
- USB write chunking (64B zero-padded): McuWriteRaw @ 0x1800a74de
- Outer header (4B): geneva.c @ 0x18009b1e0, 0x18009b2f0
- Inner command + checksum: geneva.c @ 0x180097c8c, 0x18009b6d0, 0x1800a3340
- TLS framing (0xB0 / 0xB2): geneva.c @ 0x18009799c, 0x18009bdb0
- ACK parsing (0xB0): mcuimpl.c McuParseMsg @ 0x1800a4a80

By default this module contains NO persistent-write commands (no 0xE0 write PSK,
no 0xF0/0xF4 firmware flash).
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from typing import Optional

import usb.core
import usb.util

VID_GOODIX = 0x27C6
PID_55A2 = 0x55A2

EP_OUT = 0x01
EP_IN = 0x82
USB_WRITE_CHUNK = 0x40  # McuWriteRaw @ 0x1800a74de

PACK_FLAG_CMD = 0xA0
PACK_FLAG_TLS_HANDSHAKE = 0xB0
PACK_FLAG_TLS_DATA = 0xB2

CMD_NOP = 0x00
CMD_GET_IMAGE = 0x20  # Wbdi.dll _FpMcuGetImage @ 0x180055351
CMD_FDT_DOWN = 0x32   # Wbdi.dll _FpMcuSwitchToFdtMode @ 0x18005594c (mode=1)
CMD_FDT_UP = 0x34     # Wbdi.dll _FpMcuSwitchToFdtMode @ 0x18005594c (mode=2)
CMD_FDT_MANUAL = 0x36 # Wbdi.dll _FpMcuSwitchToFdtMode @ 0x1800559ac (mode=3)
CMD_IDLE = 0x70       # Wbdi.dll FpMcuSwitchToIdleMode
CMD_WRITE_REG = 0x80
CMD_READ_REG = 0x82
CMD_DOWNLOAD_CONFIG = 0x90  # Wbdi.dll FpMcuDownloadChipConfig @ 0x180054228
CMD_SLEEP = 0x92            # Wbdi.dll realtek.c @ 0x1800acf74
CMD_RESET = 0xA2            # Wbdi.dll FpMcuResetFingerPrint
CMD_GET_OTP = 0xA6
CMD_GET_FW_VER = 0xA8
CMD_QUERY_MCU_STATE = 0xAE
CMD_ACK = 0xB0
CMD_SET_DRV_STATE = 0xC4    # Wbdi.dll McuSetDrvState @ 0x1800a5ff7
CMD_REQ_TLS = 0xD0          # Wbdi.dll _McuReqTlsConnection @ 0x1800a9cd6
CMD_TLS_ESTABLISHED = 0xD4
CMD_PRESET_PSK_READ = 0xE4

# Unconditionally blocked persistent Flash / PSK / Firmware write commands.
# Never allowed under any flag so dual-boot Windows Hello remains intact.
FORBIDDEN_FLASH_CMDS = frozenset({
    0xA4,  # MCU_ERASE_APP
    0xE0,  # PRESET_PSK_WRITE
    0xF0,  # WRITE_FIRMWARE
    0xF4,  # CHECK_FIRMWARE
    0xF8,  # ERASE_FLASH / reserved
    0xAE,  # SetEcCtrl / QUERY_MCU_STATE (realtek.c) - not needed, kept blocked
})

# Strictly read-only allowlist enforced unless explicitly overridden
READONLY_CMDS = frozenset({
    CMD_GET_FW_VER,
    CMD_PRESET_PSK_READ,
    CMD_READ_REG,
    CMD_GET_OTP,
    CMD_REQ_TLS,
    CMD_GET_IMAGE,
})

# Volatile runtime commands (RAM / sensor registers only; never touch Flash/OTP/PSK)
RUNTIME_SAFE_CMDS = frozenset({
    CMD_NOP,
    CMD_GET_IMAGE,
    CMD_FDT_DOWN,
    CMD_FDT_UP,
    CMD_FDT_MANUAL,
    CMD_IDLE,
    CMD_READ_REG,
    CMD_DOWNLOAD_CONFIG,
    CMD_SLEEP,
    CMD_RESET,
    CMD_GET_OTP,
    CMD_GET_FW_VER,
    CMD_SET_DRV_STATE,
    CMD_REQ_TLS,
    CMD_TLS_ESTABLISHED,
    CMD_PRESET_PSK_READ,
})


def calc_checksum(init: int, data: bytes, target: int = 0xAA) -> int:
    """Wbdi.dll @ 0x1800a3340: (target - (init + sum(data))) & 0xFF."""
    total = (init + sum(data)) & 0xFF
    return (target - total) & 0xFF


def pack_outer_header(pack_type_nibble: int, payload_len: int) -> bytes:
    """Wbdi.dll geneva.c @ 0x18009b2f0."""
    flags = (pack_type_nibble & 0x0F) << 4
    lo = payload_len & 0xFF
    hi = (payload_len >> 8) & 0xFF
    hdr_sum = (flags + lo + hi) & 0xFF
    return bytes((flags, lo, hi, hdr_sum))


def encode_cmd_packet(cmd: int, payload: bytes = b"", use_checksum: bool = True) -> bytes:
    """Wbdi.dll geneva.c SendCmd @ 0x180097afc-0x180097dba."""
    cmd_len = len(payload) + 1  # includes trailing 1-byte checksum
    if use_checksum:
        init = (cmd + (cmd_len & 0xFF) + ((cmd_len >> 8) & 0xFF)) & 0xFF
        csum = calc_checksum(init, payload, 0xAA)
    else:
        csum = 0x88
    inner = struct.pack("<BH", cmd, cmd_len) + payload + bytes((csum,))
    outer = pack_outer_header(0xA, len(inner))
    return outer + inner


def word_swap_16(data: bytes) -> bytes:
    """Wbdi.dll @ 0x1800551f0: byte-swap each 16-bit word."""
    out = bytearray(data)
    for i in range(0, len(out) - 1, 2):
        out[i], out[i + 1] = out[i + 1], out[i]
    return bytes(out)


def encode_tls_packet(tls_bytes: bytes) -> bytes:
    """Wbdi.dll geneva.c WriteTls @ 0x18009799c."""
    outer = pack_outer_header(0xB, len(tls_bytes))
    return outer + tls_bytes


@dataclass
class McuPacket:
    pack_flags: int
    raw_outer_payload: bytes
    cmd: Optional[int] = None
    data: bytes = b""
    tls_subhdr: bytes = b""


class GoodixUsbTransport:
    def __init__(self, vid: int = VID_GOODIX, pid: int = PID_55A2, timeout_ms: int = 5000):
        self.vid = vid
        self.pid = pid
        self.timeout_ms = timeout_ms
        self.dev: Optional[usb.core.Device] = None
        self.ep_out = EP_OUT
        self.ep_in = EP_IN
        self.intf_num = 0
        self._rx_buf = bytearray()

    def open(self) -> None:
        dev = usb.core.find(idVendor=self.vid, idProduct=self.pid)
        if dev is None:
            raise RuntimeError(f"USB device {self.vid:04x}:{self.pid:04x} not found")
        self.dev = dev
        if dev.is_kernel_driver_active(self.intf_num):
            dev.detach_kernel_driver(self.intf_num)
        dev.set_configuration()
        usb.util.claim_interface(dev, self.intf_num)

    def close(self) -> None:
        if self.dev is not None:
            try:
                usb.util.release_interface(self.dev, self.intf_num)
            except Exception:
                pass
            usb.util.dispose_resources(self.dev)
            self.dev = None

    def __enter__(self) -> "GoodixUsbTransport":
        self.open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def write_raw(self, data: bytes, timeout_ms: Optional[int] = None) -> None:
        assert self.dev is not None
        tmo = self.timeout_ms if timeout_ms is None else timeout_ms
        # Wbdi.dll McuWriteRaw @ 0x1800a74de: 64-byte zero-padded writes
        rem = len(data) % USB_WRITE_CHUNK
        if rem:
            data = data + b"\x00" * (USB_WRITE_CHUNK - rem)
        for off in range(0, len(data), USB_WRITE_CHUNK):
            self.dev.write(self.ep_out, data[off:off + USB_WRITE_CHUNK], timeout=tmo)

    def read_raw(self, size: int = 0x10000, timeout_ms: Optional[int] = None) -> bytes:
        assert self.dev is not None
        tmo = self.timeout_ms if timeout_ms is None else timeout_ms
        return bytes(self.dev.read(self.ep_in, size, timeout=tmo))

    def drain(self, timeout_ms: int = 100) -> list[bytes]:
        drained: list[bytes] = []
        while True:
            try:
                chunk = self.read_raw(4096, timeout_ms=timeout_ms)
                if not chunk:
                    break
                drained.append(chunk)
            except usb.core.USBTimeoutError:
                break
        return drained

    def recv_packet(self, timeout_ms: Optional[int] = None) -> McuPacket:
        """Read one complete outer-framed packet from EP_IN."""
        tmo = self.timeout_ms if timeout_ms is None else timeout_ms
        deadline = time.monotonic() + (tmo / 1000.0)

        while len(self._rx_buf) < 4:
            left_ms = max(1, int((deadline - time.monotonic()) * 1000))
            chunk = self.read_raw(0x10000, timeout_ms=left_ms)
            self._rx_buf.extend(chunk)

        flags, payload_len, hdr_sum = struct.unpack("<BHB", self._rx_buf[:4])
        pack_type = (flags >> 4) & 0x0F
        if pack_type not in (0xA, 0xB):
            bad = bytes(self._rx_buf[:16])
            self._rx_buf.clear()
            raise ValueError(f"Invalid outer pack_flags=0x{flags:02x}, head={bad.hex()}")

        expected_hdr_sum = (flags + (payload_len & 0xFF) + ((payload_len >> 8) & 0xFF)) & 0xFF
        if hdr_sum != expected_hdr_sum:
            bad = bytes(self._rx_buf[:16])
            self._rx_buf.clear()
            raise ValueError(
                f"Outer header checksum mismatch: got 0x{hdr_sum:02x}, "
                f"expected 0x{expected_hdr_sum:02x}, head={bad.hex()}"
            )

        total_need = 4 + payload_len
        while len(self._rx_buf) < total_need:
            left_ms = max(1, int((deadline - time.monotonic()) * 1000))
            chunk = self.read_raw(0x10000, timeout_ms=left_ms)
            self._rx_buf.extend(chunk)

        raw_payload = bytes(self._rx_buf[4:total_need])
        # Note: USB packets may be zero-padded to 64B boundary; only consume exact USB read
        # if remaining bytes are all zeros from padding of a single transfer.
        del self._rx_buf[:total_need]
        if self._rx_buf and all(b == 0 for b in self._rx_buf):
            self._rx_buf.clear()

        if pack_type == 0xB:
            if (flags >> 1) & 1:
                # 0xB2: 9-byte sub-header before TLS record (Wbdi.dll @ 0x18009be65)
                if len(raw_payload) < 9:
                    raise ValueError(f"Short 0xB2 TLS packet: {len(raw_payload)} bytes")
                inner_cmd = raw_payload[1]
                subhdr = raw_payload[4:9]
                tls_data = raw_payload[9:]
                return McuPacket(
                    pack_flags=flags,
                    raw_outer_payload=raw_payload,
                    cmd=inner_cmd,
                    data=tls_data,
                    tls_subhdr=subhdr,
                )
            return McuPacket(
                pack_flags=flags,
                raw_outer_payload=raw_payload,
                cmd=None,
                data=raw_payload,
            )

        # pack_type == 0xA: normal MCU command/response
        if len(raw_payload) < 4:
            raise ValueError(f"Short 0xA0 payload: {raw_payload.hex()}")
        cmd = raw_payload[0] & 0xFE
        cmd_len = struct.unpack("<H", raw_payload[1:3])[0]
        if 3 + cmd_len > len(raw_payload):
            raise ValueError(
                f"Inner cmd_len={cmd_len} exceeds outer payload len={len(raw_payload)}"
            )
        body_with_csum = raw_payload[3:3 + cmd_len]
        if (cmd >> 4) != 2 and cmd_len >= 1:
            last_byte = body_with_csum[-1]
            if last_byte != 0x88:
                init = (raw_payload[0] + raw_payload[1] + raw_payload[2]) & 0xFF
                rem = calc_checksum(init, body_with_csum, 0xAA)
                if rem != 0:
                    raise ValueError(
                        f"Payload checksum mismatch for cmd=0x{cmd:02x}: "
                        f"rem=0x{rem:02x}, raw={raw_payload.hex()}"
                    )
            data = body_with_csum[:-1]
        else:
            data = body_with_csum

        return McuPacket(
            pack_flags=flags,
            raw_outer_payload=raw_payload,
            cmd=cmd,
            data=data,
        )

    def send_tls_bytes(self, tls_bytes: bytes, timeout_ms: Optional[int] = None) -> None:
        """Send raw TLS handshake/record bytes wrapped in a 0xB0 outer packet."""
        pkt = encode_tls_packet(tls_bytes)
        self.write_raw(pkt, timeout_ms=timeout_ms)

    def send_cmd(
        self,
        cmd: int,
        payload: bytes = b"",
        expect_reply: bool = True,
        allow_write: bool = False,
        allow_runtime: bool = False,
        timeout_ms: Optional[int] = None,
        use_checksum: bool = True,
    ) -> tuple[Optional[McuPacket], Optional[McuPacket]]:
        """Send a 0xA0 command, read ACK (0xB0) and optional command reply."""
        if cmd in FORBIDDEN_FLASH_CMDS:
            raise PermissionError(
                f"Command 0x{cmd:02x} is permanently blocked (persistent Flash/PSK/FW write)"
            )
        if cmd == CMD_RESET and payload and (payload[0] & 0x02):
            raise PermissionError(
                "CMD_RESET (0xA2) with soft_reset_mcu bit (0x02) is blocked; use sensor-only reset 0x05"
            )
        if cmd in READONLY_CMDS:
            pass
        elif allow_runtime and cmd in RUNTIME_SAFE_CMDS:
            pass
        elif allow_write:
            pass
        else:
            raise PermissionError(
                f"Command 0x{cmd:02x} is blocked in read-only mode "
                "(pass allow_runtime=True for volatile runtime commands)"
            )
        pkt = encode_cmd_packet(cmd, payload, use_checksum=use_checksum)
        self.write_raw(pkt, timeout_ms=timeout_ms)

        ack_pkt: Optional[McuPacket] = None
        reply_pkt: Optional[McuPacket] = None

        first = self.recv_packet(timeout_ms=timeout_ms)
        if first.cmd == CMD_ACK:
            ack_pkt = first
            if expect_reply:
                reply_pkt = self.recv_packet(timeout_ms=timeout_ms)
        else:
            reply_pkt = first

        return ack_pkt, reply_pkt

    def read_register(
        self,
        addr: int,
        length: int,
        five_byte: bool = True,
        word_swap: bool = True,
        timeout_ms: Optional[int] = None,
    ) -> tuple[bytes, bytes]:
        """Wbdi.dll _FpMcuReadRegister @ 0x180055400 / _McuReadRegister @ 0x1800a9a00."""
        if five_byte:
            payload = struct.pack("<BHH", 0x00, addr, length)
        else:
            payload = struct.pack("<BHB", 0x00, addr, length)
        _ack, rep = self.send_cmd(
            CMD_READ_REG,
            payload,
            expect_reply=True,
            allow_runtime=True,
            timeout_ms=timeout_ms,
        )
        if rep is None:
            raise RuntimeError(f"No reply for 0x82 read_register(0x{addr:04x}, {length})")
        raw = rep.data
        swapped = word_swap_16(raw) if word_swap else raw
        return raw, swapped
