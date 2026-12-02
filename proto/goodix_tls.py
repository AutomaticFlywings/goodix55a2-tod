# SPDX-License-Identifier: LGPL-2.1-or-later
"""TLS 1.2 PSK server over ssl.MemoryBIO for Goodix 27c6:55a2 (Realtek RTSEC).

Derived from Wbdi.dll (3.1.57.310):
- TLS role (Host = TLS 1.2 Server, MCU = TLS 1.2 Client): sectls.c @ 0x180009120-0x1800099e4
- Version TLS 1.2 only (0x03030303): 0x1800096e7
- Ciphersuite 0x00AE = TLS_PSK_WITH_AES_128_CBC_SHA256
- Identity "Client_identity": 0x18020fca0
- Handshake trigger cmd 0xD0 [0x00, 0x00]: _McuReqTlsConnection @ 0x1800a9cd6
- Encrypted data framing 0xB2 (9-byte sub-header): _RecvTlsPackage @ 0x1800af100

SECURITY: Never print, log, or include the plaintext PSK in any output or error message.
"""

from __future__ import annotations

import ssl
import time
from pathlib import Path
from typing import Optional

from goodix_usb import (
    CMD_ACK,
    CMD_GET_IMAGE,
    CMD_REQ_TLS,
    PACK_FLAG_TLS_DATA,
    PACK_FLAG_TLS_HANDSHAKE,
    GoodixUsbTransport,
)


def load_psk(psk_path: Path) -> bytes:
    """Load 32-byte PSK from a hex file without exposing key material on error."""
    if not psk_path.is_file():
        raise FileNotFoundError(f"PSK file not found: {psk_path}")
    text = psk_path.read_text(encoding="utf-8").strip()
    try:
        psk = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"PSK file {psk_path} is not valid hex") from exc
    if len(psk) != 32:
        raise ValueError(f"Expected 32-byte PSK in {psk_path}, got {len(psk)} bytes")
    return psk


class GoodixTlsSession:
    def __init__(
        self,
        transport: GoodixUsbTransport,
        psk: bytes,
        expected_identity: str = "Client_identity",
    ):
        if len(psk) != 32:
            raise ValueError(f"PSK must be 32 bytes, got {len(psk)}")
        self.transport = transport
        self.expected_identity = expected_identity
        self.peer_identity: Optional[str] = None
        self.established = False

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.options |= ssl.OP_NO_TICKET  # PolarSSL 1.3.16 compatibility
        ctx.set_ciphers("PSK-AES128-CBC-SHA256:@SECLEVEL=0")

        expected_bytes = expected_identity.encode("ascii")

        def _psk_cb(identity) -> bytes:
            if isinstance(identity, bytes):
                ident_str = identity.decode("utf-8", errors="replace")
                matched = identity == expected_bytes
            else:
                ident_str = str(identity)
                matched = ident_str == expected_identity
            self.peer_identity = ident_str
            return psk if matched else b""

        ctx.set_psk_server_callback(_psk_cb)
        self._ctx = ctx
        self.in_bio = ssl.MemoryBIO()
        self.out_bio = ssl.MemoryBIO()
        self.sslobj = ctx.wrap_bio(self.in_bio, self.out_bio, server_side=True)

    def _flush_out_bio(self, timeout_ms: int) -> int:
        if self.out_bio.pending <= 0:
            return 0
        out_bytes = self.out_bio.read()
        if not out_bytes:
            return 0
        self.transport.send_tls_bytes(out_bytes, timeout_ms=timeout_ms)
        return len(out_bytes)

    def handshake(self, timeout_ms: int = 5000) -> dict:
        """Initiate TLS 1.2 PSK handshake via 0xD0 and exchange 0xB0 records."""
        ack, _ = self.transport.send_cmd(
            CMD_REQ_TLS,
            b"\x00\x00",
            expect_reply=False,
            allow_runtime=True,
            timeout_ms=timeout_ms,
        )
        if ack is None or ack.cmd != CMD_ACK or not ack.data or ack.data[0] != CMD_REQ_TLS:
            raise RuntimeError(f"Unexpected ACK for 0xD0 REQ_TLS: {ack}")

        rx_packets = 0
        tx_packets = 0
        for _step in range(20):
            pkt = self.transport.recv_packet(timeout_ms=timeout_ms)
            if pkt.pack_flags != PACK_FLAG_TLS_HANDSHAKE:
                raise RuntimeError(
                    f"Expected 0xB0 TLS handshake packet, got pack_flags=0x{pkt.pack_flags:02x}, "
                    f"cmd={pkt.cmd}, len={len(pkt.data)}"
                )
            rx_packets += 1
            self.in_bio.write(pkt.data)

            try:
                self.sslobj.do_handshake()
            except ssl.SSLWantReadError:
                sent = self._flush_out_bio(timeout_ms=timeout_ms)
                if sent:
                    tx_packets += 1
                continue

            # Handshake complete: flush Server ChangeCipherSpec + Server Finished
            sent = self._flush_out_bio(timeout_ms=timeout_ms)
            if sent:
                tx_packets += 1
            time.sleep(0.02)
            self.established = True
            return {
                "version": self.sslobj.version(),
                "cipher": self.sslobj.cipher(),
                "peer_identity": self.peer_identity,
                "rx_packets": rx_packets,
                "tx_packets": tx_packets,
            }

        raise RuntimeError("TLS handshake did not complete within 20 steps")

    def get_encrypted_image(
        self,
        expected_len: int = 14788,
        timeout_ms: int = 5000,
    ) -> tuple[bytes, list[dict]]:
        """Send 0x20 [0x01, 0x00] and decrypt the 0xB2 TLS image payload."""
        if not self.established:
            raise RuntimeError("TLS session is not established")

        ack, _ = self.transport.send_cmd(
            CMD_GET_IMAGE,
            b"\x01\x00",
            expect_reply=False,
            allow_runtime=True,
            timeout_ms=timeout_ms,
        )
        if ack is None or ack.cmd != CMD_ACK or not ack.data or ack.data[0] != CMD_GET_IMAGE:
            raise RuntimeError(f"Unexpected ACK for 0x20 GET_IMAGE: {ack}")

        plaintext = bytearray()
        meta: list[dict] = []

        for _ in range(16):
            pkt = self.transport.recv_packet(timeout_ms=timeout_ms)
            if pkt.pack_flags != PACK_FLAG_TLS_DATA:
                raise RuntimeError(
                    f"Expected 0xB2 TLS data packet for 0x20, got pack_flags=0x{pkt.pack_flags:02x}, "
                    f"cmd={pkt.cmd}, len={len(pkt.data)}"
                )
            meta.append(
                {
                    "pack_flags": f"0x{pkt.pack_flags:02x}",
                    "inner_cmd": f"0x{pkt.cmd:02x}" if pkt.cmd is not None else None,
                    "subhdr_hex": pkt.tls_subhdr.hex(),
                    "cipher_len": len(pkt.data),
                }
            )
            self.in_bio.write(pkt.data)

            while True:
                try:
                    chunk = self.sslobj.read(65536)
                except ssl.SSLWantReadError:
                    break
                if not chunk:
                    break
                plaintext.extend(chunk)

            if len(plaintext) >= expected_len:
                break
            if len(plaintext) > 0 and self.in_bio.pending == 0:
                # If the MCU returned an unexpected complete size, return it for inspection
                break

        return (bytes(plaintext), meta)
