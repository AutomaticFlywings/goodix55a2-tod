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
// This library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.
//
// See sigfm.h for the list of changes relative to upstream.

#include "sigfm.h"

#include <opencv2/core.hpp>
#include <opencv2/core/ocl.hpp>
#include <opencv2/features2d.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <set>
#include <utility>
#include <vector>

struct SigfmImgInfo {
    // Keypoint coordinates truncated to int, exactly as the matcher uses them
    // (Python port: (int(kp.pt[0]), int(kp.pt[1]))).
    std::vector<cv::Point2i> pts;
    // SIFT descriptors, CV_32F, pts.size() x 128.
    cv::Mat descriptors;
};

namespace {

// sigfm.cpp upstream constants (unchanged)
constexpr double distance_match = 0.75;
constexpr double length_match = 0.05;
constexpr double angle_match = 0.05;
constexpr std::size_t min_match = 5;

// Serialization
constexpr std::uint8_t kMagic[4] = {'S', 'G', 'F', 'M'};
constexpr std::uint16_t kVersion = 1;
constexpr std::uint16_t kFlagDescU8 = 0x0001;
constexpr std::uint32_t kDescCols = 128;
constexpr std::uint32_t kMaxKeypoints = 20000;
constexpr std::size_t kHeaderLen = 16;

void put16(std::vector<std::uint8_t>& b, std::uint16_t v)
{
    b.push_back(v & 0xFF);
    b.push_back(v >> 8);
}

void put32(std::vector<std::uint8_t>& b, std::uint32_t v)
{
    for (int i = 0; i < 4; i++)
        b.push_back((v >> (8 * i)) & 0xFF);
}

std::uint16_t get16(const unsigned char* p)
{
    return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}

std::uint32_t get32(const unsigned char* p)
{
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

bool descriptors_are_u8(const cv::Mat& d)
{
    for (int r = 0; r < d.rows; r++) {
        const float* row = d.ptr<float>(r);
        for (int c = 0; c < d.cols; c++) {
            const float v = row[c];
            if (!(v >= 0.0f && v <= 255.0f) || v != std::floor(v))
                return false;
        }
    }
    return true;
}

struct Angle {
    double cos;
    double sin;
};

inline double vec_len(int x, int y)
{
    // Exact for the small integer vectors used here; matches math.hypot.
    return std::sqrt(static_cast<double>(x * x + y * y));
}

} // namespace

extern "C" {

void sigfm_global_init(void)
{
    try {
        cv::ocl::setUseOpenCL(false);
    }
    catch (...) {
    }
}

SigfmImgInfo* sigfm_extract(const SigfmPix* pix, int width, int height)
{
    if (!pix || width <= 0 || height <= 0)
        return nullptr;
    try {
        cv::Mat img(height, width, CV_8UC1);
        std::memcpy(img.data, pix, static_cast<std::size_t>(width) * height);

        std::vector<cv::KeyPoint> kps;
        cv::Mat descs;
        // Defaults identical to cv2.SIFT_create(contrastThreshold=0.04,
        // edgeThreshold=10.0) used in the M3 evaluation.
        cv::SIFT::create(0, 3, 0.04, 10.0, 1.6)
            ->detectAndCompute(img, cv::noArray(), kps, descs);

        auto info = std::make_unique<SigfmImgInfo>();
        if (!descs.empty()) {
            if (descs.type() != CV_32F)
                descs.convertTo(descs, CV_32F);
            if (static_cast<std::size_t>(descs.rows) != kps.size() ||
                static_cast<std::uint32_t>(descs.cols) != kDescCols)
                return nullptr;
        }
        info->pts.reserve(kps.size());
        for (const auto& kp : kps)
            info->pts.emplace_back(static_cast<int>(kp.pt.x), static_cast<int>(kp.pt.y));
        info->descriptors = descs;
        return info.release();
    }
    catch (...) {
        return nullptr;
    }
}

void sigfm_free_info(SigfmImgInfo* info) { delete info; }

int sigfm_keypoints_count(const SigfmImgInfo* info)
{
    return info ? static_cast<int>(info->pts.size()) : 0;
}

int sigfm_match_score(const SigfmImgInfo* frame, const SigfmImgInfo* enrolled, int threshold)
{
    if (!frame || !enrolled)
        return -1;
    try {
        if (frame->descriptors.empty() || enrolled->descriptors.empty() ||
            frame->pts.size() < 2 || enrolled->pts.size() < 2)
            return 0;

        std::vector<std::vector<cv::DMatch>> knn;
        cv::BFMatcher bfm(cv::NORM_L2, false);
        bfm.knnMatch(frame->descriptors, enrolled->descriptors, knn, 2);

        // Lowe ratio test + exact (p1, p2) pair de-duplication, insertion order.
        std::vector<std::pair<cv::Point2i, cv::Point2i>> matches;
        std::set<std::array<int, 4>> seen;
        for (const auto& pair : knn) {
            if (pair.size() < 2)
                continue;
            const cv::DMatch& m1 = pair[0];
            const cv::DMatch& m2 = pair[1];
            if (m1.distance < distance_match * m2.distance) {
                const cv::Point2i& p1 = frame->pts.at(m1.queryIdx);
                const cv::Point2i& p2 = enrolled->pts.at(m1.trainIdx);
                if (seen.insert({p1.x, p1.y, p2.x, p2.y}).second)
                    matches.emplace_back(p1, p2);
            }
        }
        if (matches.size() < min_match)
            return 0;

        // Pairwise rigid-length consistency -> angle descriptors.
        std::vector<Angle> angles;
        const std::size_t n = matches.size();
        for (std::size_t j = 0; j < n; j++) {
            const auto& a = matches[j];
            for (std::size_t k = j + 1; k < n; k++) {
                const auto& b = matches[k];
                const int vx1 = a.first.x - b.first.x;
                const int vy1 = a.first.y - b.first.y;
                const int vx2 = a.second.x - b.second.x;
                const int vy2 = a.second.y - b.second.y;
                const double l1 = vec_len(vx1, vy1);
                const double l2 = vec_len(vx2, vy2);
                if (l1 == 0.0 || l2 == 0.0)
                    continue;
                if (1.0 - std::min(l1, l2) / std::max(l1, l2) <= length_match) {
                    const double prod = l1 * l2;
                    const double dot =
                        std::max(-1.0, std::min(1.0, (vx1 * vx2 + vy1 * vy2) / prod));
                    const double cross =
                        std::max(-1.0, std::min(1.0, (vx1 * vy2 - vy1 * vx2) / prod));
                    angles.push_back({M_PI / 2.0 + std::asin(dot), std::acos(cross)});
                }
            }
        }
        if (angles.size() < min_match)
            return 0;

        // Pairwise angle consistency count, with early exit at threshold.
        long count = 0;
        const std::size_t m = angles.size();
        for (std::size_t j = 0; j < m; j++) {
            const Angle& a1 = angles[j];
            for (std::size_t k = j + 1; k < m; k++) {
                const Angle& a2 = angles[k];
                const double ms = std::max(a1.sin, a2.sin);
                const double mc = std::max(a1.cos, a2.cos);
                if (ms <= 0.0 || mc <= 0.0)
                    continue;
                if (1.0 - std::min(a1.sin, a2.sin) / ms <= angle_match &&
                    1.0 - std::min(a1.cos, a2.cos) / mc <= angle_match) {
                    count++;
                    if (threshold > 0 && count >= threshold)
                        return threshold;
                }
            }
        }
        return static_cast<int>(std::min<long>(count, 0x7FFFFFFF));
    }
    catch (...) {
        return -1;
    }
}

unsigned char* sigfm_serialize_binary(const SigfmImgInfo* info, std::size_t* outlen)
{
    if (!info || !outlen)
        return nullptr;
    try {
        const std::uint32_t n = static_cast<std::uint32_t>(info->pts.size());
        const bool has_desc = !info->descriptors.empty();
        if (n > kMaxKeypoints || (has_desc && static_cast<std::uint32_t>(info->descriptors.rows) != n))
            return nullptr;
        const std::uint32_t cols = has_desc ? kDescCols : 0;
        const bool u8 = has_desc && descriptors_are_u8(info->descriptors);

        std::vector<std::uint8_t> b;
        b.reserve(kHeaderLen + n * 4 + static_cast<std::size_t>(n) * cols * (u8 ? 1 : 4));
        b.insert(b.end(), kMagic, kMagic + 4);
        put16(b, kVersion);
        put16(b, u8 ? kFlagDescU8 : 0);
        put32(b, n);
        put32(b, cols);
        for (const auto& p : info->pts) {
            put16(b, static_cast<std::uint16_t>(static_cast<std::int16_t>(p.x)));
            put16(b, static_cast<std::uint16_t>(static_cast<std::int16_t>(p.y)));
        }
        for (std::uint32_t r = 0; r < (has_desc ? n : 0); r++) {
            const float* row = info->descriptors.ptr<float>(static_cast<int>(r));
            for (std::uint32_t c = 0; c < cols; c++) {
                if (u8) {
                    b.push_back(static_cast<std::uint8_t>(row[c]));
                }
                else {
                    std::uint32_t v;
                    std::memcpy(&v, &row[c], 4);
                    put32(b, v);
                }
            }
        }

        auto* out = static_cast<unsigned char*>(std::malloc(b.size()));
        if (!out)
            return nullptr;
        std::memcpy(out, b.data(), b.size());
        *outlen = b.size();
        return out;
    }
    catch (...) {
        return nullptr;
    }
}

SigfmImgInfo* sigfm_deserialize_binary(const unsigned char* bytes, std::size_t len)
{
    if (!bytes || len < kHeaderLen)
        return nullptr;
    try {
        if (std::memcmp(bytes, kMagic, 4) != 0 || get16(bytes + 4) != kVersion)
            return nullptr;
        const std::uint16_t flags = get16(bytes + 6);
        const std::uint32_t n = get32(bytes + 8);
        const std::uint32_t cols = get32(bytes + 12);
        if ((flags & ~kFlagDescU8) != 0 || n > kMaxKeypoints)
            return nullptr;
        if (!(cols == kDescCols || (cols == 0 && n == 0)))
            return nullptr;
        const bool u8 = (flags & kFlagDescU8) != 0;
        const std::size_t need = kHeaderLen + static_cast<std::size_t>(n) * 4 +
                                 static_cast<std::size_t>(n) * cols * (u8 ? 1 : 4);
        if (len != need)
            return nullptr;

        auto info = std::make_unique<SigfmImgInfo>();
        const unsigned char* p = bytes + kHeaderLen;
        info->pts.reserve(n);
        for (std::uint32_t i = 0; i < n; i++, p += 4)
            info->pts.emplace_back(static_cast<std::int16_t>(get16(p)),
                                   static_cast<std::int16_t>(get16(p + 2)));
        if (n > 0) {
            info->descriptors.create(static_cast<int>(n), static_cast<int>(cols), CV_32F);
            for (std::uint32_t r = 0; r < n; r++) {
                float* row = info->descriptors.ptr<float>(static_cast<int>(r));
                for (std::uint32_t c = 0; c < cols; c++) {
                    if (u8) {
                        row[c] = static_cast<float>(*p++);
                    }
                    else {
                        std::uint32_t v = get32(p);
                        p += 4;
                        std::memcpy(&row[c], &v, 4);
                    }
                }
            }
        }
        return info.release();
    }
    catch (...) {
        return nullptr;
    }
}

void sigfm_free_buffer(unsigned char* buf) { std::free(buf); }

} // extern "C"
