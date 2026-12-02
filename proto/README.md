# Python reference implementation (hardware-verified)

These scripts were used to reverse-engineer and validate the protocol before the C driver was
written. They remain the readable reference for `src/gx_proto.c` and `src/gx_tls.c`.
Requirements: `python3-usb`, `python3-numpy`, `python3-pil`, `python3-opencv` (SIGFM eval).

| Script | Purpose | Writes to the sensor? |
|---|---|---|
| `goodix_usb.py` | USB framing, checksums, command allowlist (flash/PSK writes permanently blocked) | — |
| `goodix_tls.py` | TLS 1.2 PSK server over `ssl.MemoryBIO` | — |
| `gf3206.py` | GF3206 config/OTP patching, FDT bases, CRC32, 12-bit image unpacking | — |
| `gx_probe.py` | read firmware/OTP/chip ID and the sealed PSK blob + PMK HMAC (`0xE4`) | no (read-only) |
| `verify_psk.py` | check a recovered `psk.hex` against the MCU PMK HMAC | no |
| `gx_capture.py` | full init + TLS + encrypted image capture (`--bg-only`, `--count N`, `--dataset DIR`) | volatile RAM config only |
| `gx_match_eval.py` | offline NBIS vs SIGFM comparison on a captured dataset | — |

Outputs go to `proto/logs/` and `proto/out/`. **Both directories are git-ignored**: they hold your
PSK, device-unique values (OTP, PMK HMAC, DPAPI blob) and fingerprint images. Never publish them.
