#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Bench test client for the goodix55a2 TOD driver via libfprint's public API.

Runs entirely as the normal user without touching system directories:
  FP_TOD_DRIVERS_DIR=<build dir>  (the TOD loader scans lib*.so there)
  GOODIX55A2_PSK_PATH=proto/logs/psk.hex  (your own PSK, git-ignored; or set the env var)

Examples (from the repository root):
  tools/gx-fp-test.py list
  tools/gx-fp-test.py open
  tools/gx-fp-test.py init --count 3        # no finger needed
  tools/gx-fp-test.py suspend build/prints/right-index.fpt   # simulated suspend, no finger
  tools/gx-fp-test.py enroll build/prints/right-index.fpt
  tools/gx-fp-test.py verify build/prints/right-index.fpt --count 5
  tools/gx-fp-test.py identify build/prints/*.fpt --count 5

Prints are biometric templates: they are written with mode 0600 and should
stay out of version control (build/ is git-ignored).
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUILD = ROOT / "build"
DEFAULT_PSK = ROOT / "proto" / "logs" / "psk.hex"


def setup_env(args: argparse.Namespace) -> None:
    os.environ.setdefault("FP_TOD_DRIVERS_DIR", str(Path(args.build).resolve()))
    os.environ.setdefault("GOODIX55A2_PSK_PATH", str(DEFAULT_PSK))
    if args.debug:
        os.environ["G_MESSAGES_DEBUG"] = "libfprint-goodix55a2 libfprint-tod libfprint-device"


def get_device(FPrint):
    ctx = FPrint.Context()
    ctx.enumerate()
    devs = [d for d in ctx.get_devices() if d.get_driver() == "goodix55a2"]
    if not devs:
        print("No goodix55a2 device found (is FP_TOD_DRIVERS_DIR pointing at the build dir?)")
        for d in ctx.get_devices():
            print(f"  other device: {d.get_driver()} / {d.get_name()}")
        sys.exit(2)
    return ctx, devs[0]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["list", "open", "init", "suspend", "enroll", "verify", "identify"])
    ap.add_argument("prints", nargs="*", type=Path)
    ap.add_argument("--count", type=int, default=1, help="verify/identify attempts")
    ap.add_argument("--build", default=str(DEFAULT_BUILD))
    ap.add_argument("--debug", action="store_true", help="enable libfprint debug logs")
    ap.add_argument("--finger", default="RIGHT_INDEX")
    ap.add_argument("--wait", type=float, default=3.0, help="init/suspend mode: seconds before cancelling / suspending")
    ap.add_argument("--touch", action="store_true", help="suspend mode: touch after resume instead of cancelling")
    args = ap.parse_args()
    setup_env(args)

    import gi

    gi.require_version("FPrint", "2.0")
    from gi.repository import FPrint, GLib  # noqa: F401

    ctx, dev = get_device(FPrint)
    print(f"Device: {dev.get_name()} driver={dev.get_driver()} id={dev.get_device_id()} "
          f"stages={dev.get_nr_enroll_stages()} "
          f"identify={dev.has_feature(FPrint.DeviceFeature.IDENTIFY)} "
          f"storage={dev.has_feature(FPrint.DeviceFeature.STORAGE)}")
    if args.mode == "list":
        return 0

    t0 = time.monotonic()
    dev.open_sync(None)
    print(f"open: OK ({(time.monotonic() - t0) * 1000:.0f} ms)")
    rc = 0
    try:
        if args.mode == "open":
            pass

        elif args.mode == "suspend":
            # Simulated system suspend during a verify (no real sleep):
            # verify -> suspend -> resume -> verify must still be running.
            from gi.repository import Gio

            if len(args.prints) != 1:
                ap.error("suspend needs one print file")
            enrolled = FPrint.Print.deserialize(args.prints[0].read_bytes())
            loop = GLib.MainLoop()
            cancel = Gio.Cancellable()
            st = {"verify": None, "log": []}

            def log(msg):
                st["log"].append(msg)
                print(f"  [{time.monotonic() - t0:5.2f}s] {msg}")

            def verify_done(device, res, _ud=None):
                try:
                    ok, _m = device.verify_finish(res)
                    st["verify"] = "MATCH" if ok else "no match"
                except GLib.Error as e:
                    st["verify"] = f"error: {e.message}"
                log(f"verify finished: {st['verify']}")
                loop.quit()

            def do_resume():
                def done(device, res, _ud=None):
                    device.resume_finish(res)
                    log("resume OK" + (" -> touch the sensor now" if args.touch else ""))
                    if not args.touch:
                        GLib.timeout_add(int(args.wait * 1000), lambda: (log("cancelling"), cancel.cancel(), False)[2])
                dev.resume(None, done, None)
                return False

            def do_suspend():
                def done(device, res, _ud=None):
                    try:
                        device.suspend_finish(res)
                        log(f"suspend OK (verify still running: {st['verify'] is None})")
                    except GLib.Error as e:
                        log(f"suspend error: {e.message}")
                    GLib.timeout_add(1000, do_resume)
                log("suspending")
                dev.suspend(None, done, None)
                return False

            t0 = time.monotonic()
            dev.verify(enrolled, cancel, None, None, verify_done, None)
            log("verify started (do not touch yet)")
            GLib.timeout_add(int(args.wait * 1000), do_suspend)
            loop.run()

        elif args.mode == "init":
            # No finger needed: enroll runs the full 10-step init (TLS + BG
            # frame), then waits for FDT-down; we cancel that wait.
            from gi.repository import Gio

            for i in range(1, args.count + 1):
                loop = GLib.MainLoop()
                cancel = Gio.Cancellable()
                result = {}
                tmpl = FPrint.Print.new(dev)

                def done(device, res, _ud=None):
                    try:
                        device.enroll_finish(res)
                        result["err"] = None
                    except GLib.Error as e:
                        result["err"] = e
                    loop.quit()

                t0 = time.monotonic()
                dev.enroll(tmpl, cancel, None, None, done, None)
                GLib.timeout_add(int(args.wait * 1000), lambda: (cancel.cancel(), False)[1])
                loop.run()
                err = result.get("err")
                cancelled = err is not None and err.matches(Gio.io_error_quark(), Gio.IOErrorEnum.CANCELLED)
                print(f"[{i}/{args.count}] init+wait+cancel: "
                      f"{'OK (cancelled as expected)' if cancelled else 'UNEXPECTED: ' + (err.message if err else 'completed')}"
                      f" ({(time.monotonic() - t0) * 1000:.0f} ms)")
                if not cancelled:
                    rc = 1
                    break

        elif args.mode == "enroll":
            if len(args.prints) != 1:
                ap.error("enroll needs exactly one output path")
            out = args.prints[0]
            tmpl = FPrint.Print.new(dev)
            tmpl.set_finger(getattr(FPrint.Finger, args.finger))
            tmpl.set_username(os.environ.get("USER", "bench"))
            tmpl.set_description("goodix55a2 bench enroll")
            total = dev.get_nr_enroll_stages()

            def progress(device, completed, print_, user_data, error):
                if error:
                    print(f"  retry: {error.message}  (lift and place the finger again)")
                else:
                    print(f"  stage {completed}/{total} OK" + ("  -> lift, then touch again" if completed < total else ""))

            print(f"Touch the sensor {total} times; vary the finger position slightly each time.")
            t0 = time.monotonic()
            enrolled = dev.enroll_sync(tmpl, None, progress, None)
            data = enrolled.serialize()
            out.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(bytes(data))
            print(f"enroll: OK in {time.monotonic() - t0:.1f} s, template {len(bytes(data)) / 1024:.0f} KiB -> {out}")

        else:
            if not args.prints:
                ap.error(f"{args.mode} needs at least one print file")
            prints = [FPrint.Print.deserialize(p.read_bytes()) for p in args.prints]
            ok = 0
            for i in range(1, args.count + 1):
                print(f"[{i}/{args.count}] Touch the sensor...")
                t0 = time.monotonic()
                try:
                    if args.mode == "verify":
                        res = dev.verify_sync(prints[0], None, None, None)
                        matched = bool(res[0]) if isinstance(res, tuple) else bool(res)
                        label = str(args.prints[0].name)
                    else:
                        res = dev.identify_sync(prints, None, None, None)
                        match = res[0] if isinstance(res, tuple) else res
                        matched = match is not None
                        label = "-"
                        if matched:
                            for p, f in zip(prints, args.prints):
                                if p.equal(match):
                                    label = f.name
                    dt = (time.monotonic() - t0) * 1000
                    ok += matched
                    print(f"  -> {'MATCH' if matched else 'no match'} {label if matched else ''} ({dt:.0f} ms incl. touch)")
                except GLib.Error as e:
                    print(f"  -> error/retry: {e.message}")
            print(f"{args.mode}: {ok}/{args.count} matched")
    except GLib.Error as e:
        print(f"ERROR: {e.domain} {e.code}: {e.message}")
        rc = 1
    finally:
        t0 = time.monotonic()
        try:
            dev.close_sync(None)
            print(f"close: OK ({(time.monotonic() - t0) * 1000:.0f} ms)")
        except GLib.Error as e:
            print(f"close error: {e.message}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
