// SPDX-License-Identifier: LGPL-2.1-or-later
// Offline check of the C/C++ matching chain (gx_preprocess + sigfm) against
// the M3 evaluation (proto/gx_match_eval.py -> match_eval_report.json,
// "1x_52x174").  Reads the M3 dataset (*.npy, uint16 54x176) at runtime;
// nothing biometric is copied into the driver tree.
//
// usage: gx-sigfm-eval DATASET_DIR

#include <glib.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include "gx_proto.h"
}
#include "sigfm/sigfm.h"

namespace {

// proto/out/nbis_dataset/match_eval_report.json, sigfm["1x_52x174"]
const int kKpEnroll[] = {210, 277, 162, 201, 184, 195, 240, 137};
const int kKpGenuine[] = {160, 232, 254, 218, 249, 195, 201, 313, 121, 140};
const int kKpImpostor[] = {259, 190, 156, 137, 149, 220, 153, 175, 240, 144};
const long kGenuine[] = {1488584, 1448300, 2598335, 3722719, 5604005,
                         5257655, 3100101, 0, 1619, 9422};
const long kImpostor[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
constexpr int kThreshold = 25;

using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point t0)
{
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

bool load_npy_u16(const std::string& path, std::vector<guint16>& out)
{
    gchar* data = nullptr;
    gsize len = 0;
    if (!g_file_get_contents(path.c_str(), &data, &len, nullptr))
        return false;
    bool ok = false;
    if (len > 10 && std::memcmp(data, "\x93NUMPY", 6) == 0 && data[6] == 1) {
        guint16 hlen = static_cast<guint8>(data[8]) | (static_cast<guint8>(data[9]) << 8);
        std::string hdr(data + 10, std::min<gsize>(hlen, len - 10));
        gsize off = 10 + hlen;
        if (hdr.find("'<u2'") != std::string::npos &&
            hdr.find("'fortran_order': False") != std::string::npos &&
            hdr.find("(54, 176)") != std::string::npos &&
            len - off == GX_IMG_PIXELS * 2) {
            out.resize(GX_IMG_PIXELS);
            for (int i = 0; i < GX_IMG_PIXELS; i++)
                out[i] = static_cast<guint8>(data[off + 2 * i]) |
                         (static_cast<guint8>(data[off + 2 * i + 1]) << 8);
            ok = true;
        }
    }
    g_free(data);
    return ok;
}

struct Frame {
    std::string name;
    SigfmImgInfo* info = nullptr;
};

bool load_group(const std::string& dir, const char* prefix, int n,
                const std::vector<guint16>& bg, std::vector<Frame>& out, double& extract_ms)
{
    for (int i = 1; i <= n; i++) {
        char name[64];
        std::snprintf(name, sizeof(name), "%s_%02d", prefix, i);
        std::vector<guint16> img;
        if (!load_npy_u16(dir + "/" + name + ".npy", img)) {
            std::fprintf(stderr, "cannot load %s/%s.npy\n", dir.c_str(), name);
            return false;
        }
        guint8 feat[GX_FEAT_H * GX_FEAT_W];
        gx_preprocess(img.data(), bg.data(), feat);
        auto t0 = Clock::now();
        Frame f;
        f.name = name;
        f.info = sigfm_extract(feat, GX_FEAT_W, GX_FEAT_H);
        extract_ms += ms_since(t0);
        if (!f.info)
            return false;
        out.push_back(f);
    }
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s DATASET_DIR\n", argv[0]);
        return 2;
    }
    const std::string dir = argv[1];
    sigfm_global_init();

    std::vector<guint16> bg;
    if (!load_npy_u16(dir + "/bg_calib.npy", bg)) {
        std::fprintf(stderr, "SKIP: M3 dataset not found in %s\n", dir.c_str());
        return 77; // meson "skipped"
    }

    std::vector<Frame> enroll, genuine, impostor;
    double extract_ms = 0;
    if (!load_group(dir, "enroll", 8, bg, enroll, extract_ms) ||
        !load_group(dir, "genuine", 10, bg, genuine, extract_ms) ||
        !load_group(dir, "impostor", 10, bg, impostor, extract_ms))
        return 1;

    int failures = 0;
    bool exact = true;

    auto check_kp = [&](const std::vector<Frame>& g, const int* want, const char* label) {
        std::printf("keypoints %-9s:", label);
        for (size_t i = 0; i < g.size(); i++) {
            int kp = sigfm_keypoints_count(g[i].info);
            std::printf(" %d%s", kp, kp == want[i] ? "" : "*");
            if (kp != want[i])
                exact = false;
        }
        std::printf("\n");
    };
    check_kp(enroll, kKpEnroll, "enroll");
    check_kp(genuine, kKpGenuine, "genuine");
    check_kp(impostor, kKpImpostor, "impostor");

    // Full scores (no early exit) for parity with the Python report.
    auto full_scores = [&](const std::vector<Frame>& probes, const long* want, const char* label,
                           int& accepted, double& t_full, double& t_early) {
        accepted = 0;
        std::printf("scores    %-9s:", label);
        for (size_t i = 0; i < probes.size(); i++) {
            long best = 0;
            auto t0 = Clock::now();
            for (const auto& e : enroll) {
                int s = sigfm_match_score(probes[i].info, e.info, 0);
                if (s < 0) {
                    std::printf(" ERR");
                    failures++;
                }
                best = std::max<long>(best, s);
            }
            t_full += ms_since(t0);

            // Early-exit path as used by the driver.
            t0 = Clock::now();
            int early = 0;
            for (size_t k = 0; k < enroll.size() && early < kThreshold; k++)
                early = std::max(early, sigfm_match_score(probes[i].info, enroll[k].info, kThreshold));
            t_early += ms_since(t0);
            if (early != std::min<long>(best, kThreshold)) {
                std::printf(" [early-exit mismatch %d]", early);
                failures++;
            }
            if (early >= kThreshold)
                accepted++;

            std::printf(" %ld%s", best, best == want[i] ? "" : "*");
            if (best != want[i])
                exact = false;
            if ((best >= kThreshold) != (want[i] >= kThreshold)) {
                std::printf("(DECISION DIFFERS)");
                failures++;
            }
        }
        std::printf("\n");
    };

    int gen_acc = 0, imp_acc = 0;
    double tg_full = 0, tg_early = 0, ti_full = 0, ti_early = 0;
    full_scores(genuine, kGenuine, "genuine", gen_acc, tg_full, tg_early);
    full_scores(impostor, kImpostor, "impostor", imp_acc, ti_full, ti_early);

    std::printf("threshold %d: genuine accepted %d/10 (FRR %.1f%%), impostor accepted %d/10 "
                "(FAR %.1f%%)\n",
                kThreshold, gen_acc, 100.0 * (10 - gen_acc) / 10, imp_acc, 100.0 * imp_acc / 10);
    std::printf("timing: extract %.2f ms/frame; verify vs 8 frames: full %.1f ms, early-exit "
                "%.1f ms (genuine avg); impostor full %.1f ms, early %.1f ms\n",
                extract_ms / 28, tg_full / 10, tg_early / 10, ti_full / 10, ti_early / 10);

    // Serialization round trip must not change any score.
    size_t total = 0;
    for (auto& e : enroll) {
        size_t len = 0;
        unsigned char* buf = sigfm_serialize_binary(e.info, &len);
        if (!buf) {
            failures++;
            continue;
        }
        total += len;
        SigfmImgInfo* back = sigfm_deserialize_binary(buf, len);
        // corrupt length must be rejected
        SigfmImgInfo* bad = sigfm_deserialize_binary(buf, len - 1);
        if (bad) {
            std::printf("truncated blob accepted!\n");
            failures++;
            sigfm_free_info(bad);
        }
        sigfm_free_buffer(buf);
        if (!back) {
            failures++;
            continue;
        }
        for (const auto& g : genuine) {
            if (sigfm_match_score(g.info, back, 0) != sigfm_match_score(g.info, e.info, 0)) {
                std::printf("score changed after round trip (%s)\n", e.name.c_str());
                failures++;
                break;
            }
        }
        sigfm_free_info(back);
    }
    std::printf("serialized template: %.1f KiB per frame (=> ~%.0f KiB for 15 stages)\n",
                total / 8.0 / 1024.0, total / 8.0 * 15 / 1024.0);

    std::printf("parity with Python report: %s\n", exact ? "EXACT" : "decision-equivalent (see *)");

    for (auto* g : {&enroll, &genuine, &impostor})
        for (auto& f : *g)
            sigfm_free_info(f.info);

    if (gen_acc != 9 || imp_acc != 0)
        failures++;
    std::printf("%s\n", failures ? "FAILED" : "PASSED");
    return failures ? 1 : 0;
}
