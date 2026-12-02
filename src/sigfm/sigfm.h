// SPDX-License-Identifier: LGPL-2.1-or-later
// SIGFM algorithm for libfprint (goodix55a2 adaptation)
//
// Copyright (C) 2022 Matthieu CHARETTE <matthieu.charette@gmail.com>
// Copyright (c) 2022 Natasha England-Elbro <ashenglandelbro@protonmail.com>
// Copyright (c) 2022 Timur Mangliev <tigrmango@gmail.com>
//
// This library is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 2.1 of the License, or (at your option) any later version.
//
// Adapted from re/upstream/libfprint-goodixtls branch
// 0x00002a/libfprint-sigfm:libfprint/sigfm/{sigfm.h,sigfm.cpp}.
// Changes for goodix55a2 (M4):
//   * scoring semantics aligned with the M3 evaluated Python port
//     (proto/gx_match_eval.py sigfm_match_score): exact (p1, p2) pair
//     de-duplication, unique-match count gate, integer-truncated keypoints;
//   * optional early exit once the score reaches a threshold;
//   * compact versioned binary serialization (uint8 SIFT descriptors when
//     lossless) with full bounds checking;
//   * no exceptions cross the C ABI.

#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned char SigfmPix;
typedef struct SigfmImgInfo SigfmImgInfo;

/* Extract SIFT keypoints/descriptors from a width x height 8-bit image.
 * Returns NULL on failure. */
SigfmImgInfo *sigfm_extract (const SigfmPix *pix, int width, int height);

void sigfm_free_info (SigfmImgInfo *info);

int sigfm_keypoints_count (const SigfmImgInfo *info);

/* Score how well @frame matches @enrolled.  If @threshold > 0 the computation
 * stops as soon as the score reaches @threshold (the returned score is then
 * exactly @threshold).  Returns < 0 on internal error. */
int sigfm_match_score (const SigfmImgInfo *frame,
                       const SigfmImgInfo *enrolled,
                       int                 threshold);

/* Serialize; returns a malloc()ed buffer (free with sigfm_free_buffer). */
unsigned char *sigfm_serialize_binary (const SigfmImgInfo *info, size_t *outlen);

/* Deserialize; returns NULL on malformed input. */
SigfmImgInfo *sigfm_deserialize_binary (const unsigned char *bytes, size_t len);

void sigfm_free_buffer (unsigned char *buf);

/* Disable OpenCL usage (fprintd runs with MemoryDenyWriteExecute=yes). */
void sigfm_global_init (void);

#ifdef __cplusplus
}
#endif
