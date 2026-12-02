#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""M3 Offline Fingerprint Matcher Evaluator for Goodix 27c6:55a2 (GF3206, 54x176).

Evaluates a captured dataset (bg_calib.npy + enroll_01..08.npy + genuine_01..10.npy + impostor_01..10.npy)
using BOTH:
  1. System Ubuntu 26.04 libfprint NBIS (mindtct + bozorth3) directly via libfprint-2.so.2 + libfprint-2-tod.so.1
  2. SIGFM (exact Python port of re/upstream/libfprint-goodixtls remotes/origin/0x00002a/libfprint-sigfm:
     libfprint/sigfm/sigfm.cpp — OpenCV SIFT + Lowe 0.75 ratio + pairwise length/angle rigid-geometry consistency)

Produces score distributions (genuine vs impostor), FRR, FAR, EER/optimal threshold, and JSON report.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import math
from pathlib import Path
from typing import Optional

import numpy as np


def preprocess_frame(
    img_12bit: np.ndarray,
    bg_12bit: np.ndarray,
    *,
    crop_border: bool = True,
    align4: bool = False,
    dark_ridges: bool = True,
    p_clip: tuple[float, float] = (1.0, 99.0),
) -> np.ndarray:
    """Subtract background calibration frame and map to 8-bit grayscale.

    On GF3206, ridges decrease ADC counts, so (bg - img) > 0 on ridges.
    dark_ridges=True maps ridges -> 0 (black), valleys -> 255 (white).
    """
    diff = np.clip(bg_12bit.astype(np.float32) - img_12bit.astype(np.float32), 0.0, None)
    if crop_border:
        if align4:
            # 54x176 -> 52x172 (172 % 4 == 0, safe for pixman fpi_image_resize)
            diff = diff[1:-1, 2:-2]
        else:
            # 54x176 -> 52x174 (exact active sensing interior)
            diff = diff[1:-1, 1:-1]
    lo, hi = np.percentile(diff, p_clip)
    denom = max(float(hi - lo), 1.0)
    u8 = np.clip((diff - float(lo)) * 255.0 / denom, 0.0, 255.0).astype(np.uint8)
    if dark_ridges:
        u8 = (255 - u8).astype(np.uint8)
    return np.ascontiguousarray(u8)


# ---------------------------------------------------------------------------
# 1. System libfprint NBIS (mindtct + bozorth3) evaluator via ctypes
# ---------------------------------------------------------------------------

class SystemLibfprintNbis:
    """Direct interface to Ubuntu 26.04's installed libfprint-2.so.2 + libfprint-2-tod.so.1."""

    def __init__(self) -> None:
        import gi

        gi.require_version("FPrint", "2.0")
        from gi.repository import FPrint, GLib  # noqa: F401

        self.GLib = GLib
        self.fp = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libfprint-2.so.2", mode=ctypes.RTLD_GLOBAL)
        self.tod = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libfprint-2-tod.so.1", mode=ctypes.RTLD_GLOBAL)
        self.gobj = ctypes.CDLL("libgobject-2.0.so.0", mode=ctypes.RTLD_GLOBAL)

        self.fp.fp_image_new.argtypes = [ctypes.c_int, ctypes.c_int]
        self.fp.fp_image_new.restype = ctypes.c_void_p
        self.fp.fp_image_detect_minutiae.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self.fp.fp_image_detect_minutiae_finish.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.fp.fp_image_detect_minutiae_finish.restype = ctypes.c_int
        self.fp.fp_image_get_minutiae.argtypes = [ctypes.c_void_p]
        self.fp.fp_image_get_minutiae.restype = ctypes.c_void_p
        self.fp.fp_print_get_type.restype = ctypes.c_size_t

        self.gobj.g_object_new.restype = ctypes.c_void_p
        self.gobj.g_object_unref.argtypes = [ctypes.c_void_p]

        self.tod.fpi_image_resize.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]
        self.tod.fpi_image_resize.restype = ctypes.c_void_p
        self.tod.fpi_print_set_type.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.tod.fpi_print_add_from_image.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.tod.fpi_print_add_from_image.restype = ctypes.c_int
        self.tod.fpi_print_bz3_match.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.tod.fpi_print_bz3_match.restype = ctypes.c_int
        self._cb_type = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)

    def extract_print(self, u8_img: np.ndarray, *, scale: int = 1, flags: int = 8, ppmm: float = 19.685):
        h, w = u8_img.shape
        p = self.fp.fp_image_new(w, h)
        data_ptr = ctypes.c_void_p.from_address(p + 48).value
        ctypes.memmove(data_ptr, u8_img.tobytes(), w * h)
        ctypes.c_uint32.from_address(p + 40).value = flags
        if scale > 1:
            p2 = self.tod.fpi_image_resize(p, scale, scale)
            self.gobj.g_object_unref(p)
            p = p2
        ctypes.c_double.from_address(p + 32).value = ppmm

        loop = self.GLib.MainLoop()
        done: list[int] = []

        @self._cb_type
        def cb(src, res, udata):
            err = ctypes.c_void_p()
            ok = self.fp.fp_image_detect_minutiae_finish(src, res, ctypes.byref(err))
            done.append(int(ok))
            loop.quit()

        self.fp.fp_image_detect_minutiae(p, None, cb, None)
        loop.run()
        if not done or not done[0]:
            self.gobj.g_object_unref(p)
            return 0, None

        parr = self.fp.fp_image_get_minutiae(p)
        nmin = int(ctypes.c_uint32.from_address(parr + 8).value)
        pr = self.gobj.g_object_new(
            ctypes.c_size_t(self.fp.fp_print_get_type()),
            ctypes.c_char_p(b"driver"),
            ctypes.c_char_p(b"goodix55a2"),
            ctypes.c_char_p(b"device-id"),
            ctypes.c_char_p(b"0"),
            ctypes.c_void_p(None),
        )
        self.tod.fpi_print_set_type(pr, 2)  # FPI_PRINT_NBIS
        err = ctypes.c_void_p()
        ok2 = self.tod.fpi_print_add_from_image(pr, p, ctypes.byref(err))
        self.gobj.g_object_unref(p)
        if not ok2:
            self.gobj.g_object_unref(pr)
            return nmin, None
        return nmin, pr

    def match_score(self, pr_tmpl: ctypes.c_void_p, pr_probe: ctypes.c_void_p) -> int:
        if pr_tmpl is None or pr_probe is None:
            return 0
        lo, hi = 0, 400
        while lo < hi:
            mid = (lo + hi + 1) // 2
            err = ctypes.c_void_p()
            res = self.tod.fpi_print_bz3_match(pr_tmpl, pr_probe, mid, ctypes.byref(err))
            if res == 1:
                lo = mid
            else:
                hi = mid - 1
        return lo


# ---------------------------------------------------------------------------
# 2. Exact SIGFM Python port (from libfprint-goodixtls sigfm.cpp)
# ---------------------------------------------------------------------------

def sigfm_available() -> bool:
    try:
        import cv2  # noqa: F401
        return hasattr(cv2, "SIFT_create")
    except Exception:
        return False


def sigfm_extract(u8_img: np.ndarray, *, contrast_threshold: float = 0.04, edge_threshold: float = 10.0):
    import cv2

    sift = cv2.SIFT_create(contrastThreshold=contrast_threshold, edgeThreshold=edge_threshold)
    kps, descs = sift.detectAndCompute(u8_img, None)
    pts = [(int(kp.pt[0]), int(kp.pt[1])) for kp in kps]
    return pts, descs


def sigfm_match_score(
    frame_info: tuple[list[tuple[int, int]], Optional[np.ndarray]],
    enrolled_info: tuple[list[tuple[int, int]], Optional[np.ndarray]],
    *,
    distance_match: float = 0.75,
    length_match: float = 0.05,
    angle_match: float = 0.05,
    min_match: int = 5,
) -> int:
    """Exact algorithm from libfprint/sigfm/sigfm.cpp (SIFT + Lowe ratio + rigid length/angle check)."""
    import cv2

    pts_f, desc_f = frame_info
    pts_e, desc_e = enrolled_info
    if desc_f is None or desc_e is None or len(pts_f) < 2 or len(pts_e) < 2:
        return 0

    bfm = cv2.BFMatcher()
    knn = bfm.knnMatch(desc_f, desc_e, k=2)

    unique_matches: list[tuple[tuple[int, int], tuple[int, int]]] = []
    seen: set[tuple[tuple[int, int], tuple[int, int]]] = set()
    for pair in knn:
        if len(pair) < 2:
            continue
        m1, m2 = pair[0], pair[1]
        if m1.distance < distance_match * m2.distance:
            key = (pts_f[m1.queryIdx], pts_e[m1.trainIdx])
            if key not in seen:
                seen.add(key)
                unique_matches.append(key)

    if len(unique_matches) < min_match:
        return 0

    angles: list[tuple[float, float]] = []
    n = len(unique_matches)
    for j in range(n):
        p1_a, p2_a = unique_matches[j]
        for k in range(j + 1, n):
            p1_b, p2_b = unique_matches[k]
            vx1, vy1 = p1_a[0] - p1_b[0], p1_a[1] - p1_b[1]
            vx2, vy2 = p2_a[0] - p2_b[0], p2_a[1] - p2_b[1]
            l1 = math.hypot(vx1, vy1)
            l2 = math.hypot(vx2, vy2)
            if l1 == 0.0 or l2 == 0.0:
                continue
            if 1.0 - min(l1, l2) / max(l1, l2) <= length_match:
                prod = l1 * l2
                dot = max(-1.0, min(1.0, (vx1 * vx2 + vy1 * vy2) / prod))
                cross = max(-1.0, min(1.0, (vx1 * vy2 - vy1 * vx2) / prod))
                a_cos = (math.pi / 2.0) + math.asin(dot)
                a_sin = math.acos(cross)
                angles.append((a_cos, a_sin))

    if len(angles) < min_match:
        return 0

    count = 0
    m = len(angles)
    for j in range(m):
        c1, s1 = angles[j]
        for k in range(j + 1, m):
            c2, s2 = angles[k]
            ms = max(s1, s2)
            mc = max(c1, c2)
            if ms <= 0.0 or mc <= 0.0:
                continue
            if (1.0 - min(s1, s2) / ms <= angle_match) and (1.0 - min(c1, c2) / mc <= angle_match):
                count += 1
    return count


def summarize_thresholds(genuine_scores: list[int], impostor_scores: list[int]) -> dict:
    """Compute FAR/FRR curve and recommend optimal threshold maximizing separation with FAR=0."""
    max_imp = max(impostor_scores) if impostor_scores else 0
    min_gen = min(genuine_scores) if genuine_scores else 0
    cand_thresholds = sorted(set([1, 5, 10, 15, 20, 25, 30, 40, 50, max_imp + 1, (max_imp + min_gen) // 2]))
    cand_thresholds = [t for t in cand_thresholds if t > 0]
    curve = []
    for t in cand_thresholds:
        frr = sum(1 for s in genuine_scores if s < t) / max(len(genuine_scores), 1)
        far = sum(1 for s in impostor_scores if s >= t) / max(len(impostor_scores), 1)
        curve.append({"threshold": t, "frr": round(frr, 4), "far": round(far, 4)})

    zero_far_t = max_imp + 1
    zero_far_frr = sum(1 for s in genuine_scores if s < zero_far_t) / max(len(genuine_scores), 1)
    margin = min_gen - max_imp
    return {
        "genuine": {
            "scores": genuine_scores,
            "min": min(genuine_scores) if genuine_scores else 0,
            "median": float(np.median(genuine_scores)) if genuine_scores else 0.0,
            "max": max(genuine_scores) if genuine_scores else 0,
        },
        "impostor": {
            "scores": impostor_scores,
            "min": min(impostor_scores) if impostor_scores else 0,
            "median": float(np.median(impostor_scores)) if impostor_scores else 0.0,
            "max": max(impostor_scores) if impostor_scores else 0,
        },
        "zero_far_threshold": zero_far_t,
        "zero_far_frr": round(zero_far_frr, 4),
        "separation_margin": margin,
        "curve": curve,
    }


def load_group(ds_dir: Path, prefix: str) -> list[tuple[str, np.ndarray]]:
    files = sorted(ds_dir.glob(f"{prefix}_*.npy"))
    return [(p.stem, np.load(p)) for p in files]


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate GF3206 dataset with system NBIS and SIGFM")
    parser.add_argument("dataset_dir", type=Path, help="Directory with bg_calib.npy and enroll/genuine/impostor .npy")
    parser.add_argument("--report", type=Path, default=None, help="Optional JSON report path")
    args = parser.parse_args()

    ds = args.dataset_dir
    bg = np.load(ds / "bg_calib.npy")
    enroll = load_group(ds, "enroll")
    genuine = load_group(ds, "genuine")
    impostor = load_group(ds, "impostor")

    if not enroll:
        # Fallback smoke mode on finger_01..03 in proto/out
        fingers = load_group(ds, "finger")
        if not fingers:
            raise SystemExit(f"No enroll_*.npy or finger_*.npy found in {ds}")
        print(f"Smoke mode on {len(fingers)} finger_*.npy frames in {ds}")
        nbis = SystemLibfprintNbis()
        u8s = [preprocess_frame(img, bg, crop_border=True, align4=True, dark_ridges=True) for _, img in fingers]
        extracted = [nbis.extract_print(u, scale=1, flags=8) for u in u8s]
        print("NBIS minutiae:", [x[0] for x in extracted])
        for i in range(len(extracted)):
            for j in range(i + 1, len(extracted)):
                print(f"  NBIS score {fingers[i][0]} vs {fingers[j][0]}: {nbis.match_score(extracted[i][1], extracted[j][1])}")
        if sigfm_available():
            feats = [sigfm_extract(u) for u in u8s]
            print("SIGFM keypoints:", [len(x[0]) for x in feats])
            for i in range(len(feats)):
                for j in range(i + 1, len(feats)):
                    print(f"  SIGFM score {fingers[i][0]} vs {fingers[j][0]}: {sigfm_match_score(feats[i], feats[j])}")
        else:
            print("SIGFM skipped: python3-opencv (cv2.SIFT_create) not installed.")
        return 0

    print(f"Loaded dataset from {ds}: enroll={len(enroll)}, genuine={len(genuine)}, impostor={len(impostor)}")
    report: dict = {
        "dataset_dir": str(ds),
        "counts": {"enroll": len(enroll), "genuine": len(genuine), "impostor": len(impostor)},
    }

    # --- 1. System libfprint NBIS ---
    nbis = SystemLibfprintNbis()
    en_nbis = [nbis.extract_print(preprocess_frame(img, bg, crop_border=True, align4=True), scale=1, flags=8) for _, img in enroll]
    ge_nbis = [nbis.extract_print(preprocess_frame(img, bg, crop_border=True, align4=True), scale=1, flags=8) for _, img in genuine]
    im_nbis = [nbis.extract_print(preprocess_frame(img, bg, crop_border=True, align4=True), scale=1, flags=8) for _, img in impostor]

    nbis_gen_scores = [max((nbis.match_score(e[1], g[1]) for e in en_nbis), default=0) for g in ge_nbis]
    nbis_imp_scores = [max((nbis.match_score(e[1], im[1]) for e in en_nbis), default=0) for im in im_nbis]
    report["nbis"] = {
        "minutiae_enroll": [x[0] for x in en_nbis],
        "minutiae_genuine": [x[0] for x in ge_nbis],
        "minutiae_impostor": [x[0] for x in im_nbis],
        "summary": summarize_thresholds(nbis_gen_scores, nbis_imp_scores),
    }
    print("\n=== 1. System libfprint NBIS (mindtct + bozorth3, 52x172) ===")
    print("  Minutiae counts (enroll):", report["nbis"]["minutiae_enroll"])
    print("  Genuine max scores:      ", nbis_gen_scores)
    print("  Impostor max scores:     ", nbis_imp_scores)
    print(f"  Zero-FAR threshold={report['nbis']['summary']['zero_far_threshold']}, FRR={report['nbis']['summary']['zero_far_frr']:.1%}")

    # --- 2. SIGFM (OpenCV SIFT + geometric consistency) ---
    if sigfm_available():
        sigfm_results = {}
        for scale_label, up_factor in (("1x_52x174", 1), ("2x_104x348", 2)):
            import cv2

            def prep(img: np.ndarray) -> np.ndarray:
                u = preprocess_frame(img, bg, crop_border=True, align4=False, dark_ridges=True)
                if up_factor > 1:
                    u = cv2.resize(u, (u.shape[1] * up_factor, u.shape[0] * up_factor), interpolation=cv2.INTER_CUBIC)
                return u

            en_f = [sigfm_extract(prep(img)) for _, img in enroll]
            ge_f = [sigfm_extract(prep(img)) for _, img in genuine]
            im_f = [sigfm_extract(prep(img)) for _, img in impostor]

            gen_scores = [max((sigfm_match_score(g, e) for e in en_f), default=0) for g in ge_f]
            imp_scores = [max((sigfm_match_score(im, e) for e in en_f), default=0) for im in im_f]
            summ = summarize_thresholds(gen_scores, imp_scores)
            sigfm_results[scale_label] = {
                "keypoints_enroll": [len(x[0]) for x in en_f],
                "keypoints_genuine": [len(x[0]) for x in ge_f],
                "keypoints_impostor": [len(x[0]) for x in im_f],
                "summary": summ,
            }
            print(f"\n=== 2. SIGFM ({scale_label}, default SIFT + sigfm.cpp params) ===")
            print("  Keypoints (enroll):", sigfm_results[scale_label]["keypoints_enroll"])
            print("  Genuine scores:    ", gen_scores)
            print("  Impostor scores:   ", imp_scores)
            print(
                f"  Zero-FAR threshold={summ['zero_far_threshold']}, "
                f"FRR={summ['zero_far_frr']:.1%}, margin={summ['separation_margin']}"
            )
        report["sigfm"] = sigfm_results
    else:
        print("\n=== 2. SIGFM skipped (install python3-opencv to run) ===")
        report["sigfm"] = {"available": False}

    out_path = args.report if args.report is not None else (ds / "match_eval_report.json")
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nReport saved: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
