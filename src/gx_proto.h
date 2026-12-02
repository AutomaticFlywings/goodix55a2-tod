/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Goodix 27c6:55a2 (GF3206 / Realtek RTSEC) protocol helpers.
 *
 * Pure functions only (no USB, no libfprint).  Every constant and formula is a
 * direct translation of the hardware-verified Python reference in proto/
 * (goodix_usb.py, gf3206.py, gx_match_eval.py) and of docs/PROTOCOL.md, which
 * binds each item to Wbdi.dll 3.1.57.310 addresses or real-device logs.
 *
 * SAFETY: gx_encode_cmd() enforces a strict allowlist.  Persistent Flash /
 * PSK / firmware commands (0xA4, 0xE0, 0xF0, 0xF4, 0xF8, 0xAE) and 0xA2 with
 * the soft_reset_mcu bit (0x02) can never be encoded.
 */
#pragma once

#include <glib.h>

G_BEGIN_DECLS

#define GX_VID                 0x27c6
#define GX_PID                 0x55a2
#define GX_EP_OUT              0x01
#define GX_EP_IN               0x82
#define GX_USB_CHUNK           64        /* McuWriteRaw @ 0x1800a74de */

/* Outer pack_flags (PROTOCOL.md §2.2 / §2.4) */
#define GX_PACK_CMD            0xA0
#define GX_PACK_TLS            0xB0
#define GX_PACK_TLS_DATA       0xB2

/* Commands used by this driver (PROTOCOL.md §3) */
#define GX_CMD_GET_IMAGE       0x20
#define GX_CMD_FDT_DOWN        0x32
#define GX_CMD_FDT_UP          0x34
#define GX_CMD_FDT_MANUAL      0x36
#define GX_CMD_IDLE            0x70
#define GX_CMD_READ_REG        0x82
#define GX_CMD_DOWNLOAD_CONFIG 0x90
#define GX_CMD_RESET           0xA2
#define GX_CMD_GET_OTP         0xA6
#define GX_CMD_GET_FW_VER      0xA8
#define GX_CMD_ACK             0xB0
#define GX_CMD_SET_DRV_STATE   0xC4
#define GX_CMD_REQ_TLS         0xD0

/* GF3206 geometry (PROTOCOL.md §1 / §4) */
#define GX_CHIP_ID_GF3206      0x2208
#define GX_RAW_ROWS            176
#define GX_RAW_COLS            56
#define GX_ACTIVE_COLS         54
#define GX_IMG_H               54        /* post-transpose */
#define GX_IMG_W               176
#define GX_IMG_PIXELS          (GX_IMG_H * GX_IMG_W)
#define GX_RAW_IMAGE_BYTES     (GX_RAW_ROWS * GX_RAW_COLS * 3 / 2)   /* 14784 */
#define GX_TLS_IMAGE_BYTES     (GX_RAW_IMAGE_BYTES + 4)               /* 14788 */
#define GX_FDT_BASE_BYTES      20
#define GX_FDT_AREA_MASK_ALL   0x03FF
#define GX_CONFIG_BYTES        256
#define GX_OTP_BYTES           32

/* SIGFM input: active interior [1:53, 1:175] of the 54x176 frame */
#define GX_FEAT_H              (GX_IMG_H - 2)   /* 52 */
#define GX_FEAT_W              (GX_IMG_W - 2)   /* 174 */

#define GX_ERROR (gx_error_quark ())
GQuark gx_error_quark (void);

typedef enum {
  GX_ERROR_FORBIDDEN,
  GX_ERROR_PROTO,
} GxError;

/* ---- framing ---- */
guint8      gx_checksum (guint8        init,
                         const guint8 *data,
                         gsize         len);

gboolean    gx_cmd_allowed (guint8        cmd,
                            const guint8 *payload,
                            gsize         len);

/* Full 0xA0 packet (outer header + inner cmd + checksum), NOT padded. */
GByteArray *gx_encode_cmd (guint8        cmd,
                           const guint8 *payload,
                           gsize         len,
                           GError      **error);

/* 0xB0 packet carrying raw TLS record bytes, NOT padded. */
GByteArray *gx_encode_tls (const guint8 *data,
                           gsize         len);

/* Pad to a multiple of GX_USB_CHUNK with zeros (in place). */
void        gx_pad_to_chunk (GByteArray *pkt);

typedef struct {
  guint8  pack_flags;   /* 0xA0 / 0xB0 / 0xB2 */
  guint8  cmd;          /* 0xA0: payload[0] & 0xFE; 0xB2: inner cmd; 0xB0: 0 */
  GBytes *data;         /* 0xA0: body w/o checksum; 0xB0: payload; 0xB2: payload[9:] */
} GxPacket;

void        gx_packet_clear (GxPacket *pkt);

typedef enum {
  GX_PARSE_NEED_MORE = 0,
  GX_PARSE_OK,
  GX_PARSE_ERROR,
} GxParseResult;

/* Consume one packet from the front of @rx (leading 0x00 padding skipped). */
GxParseResult gx_parse_packet (GByteArray *rx,
                               GxPacket   *out,
                               GError    **error);

void        gx_word_swap16 (guint8 *data,
                            gsize   len);

/* ---- image integrity ---- */
guint32     gx_crc32_mpeg2 (const guint8 *data,
                            gsize         len);
gboolean    gx_image_crc_ok (const guint8 *img,
                             gsize         len,
                             guint32      *calc,
                             guint32      *expected);

/* ---- GF3206 config / OTP / FDT ---- */
extern const guint8 gx_gf3206_default_config[GX_CONFIG_BYTES];
extern const guint8 gx_gf3206_fdt_init_base[GX_FDT_BASE_BYTES];

guint16     gx_config_checksum (const guint8 *cfg);
void        gx_parse_otp (const guint8 *otp,
                          gsize         len,
                          guint16      *tcode,
                          guint16      *diff);
gboolean    gx_build_config (const guint8 *otp,
                             gsize         otp_len,
                             guint8        cfg_out[GX_CONFIG_BYTES],
                             guint16      *tcode,
                             guint16      *diff);
void        gx_fdt_down_base (const guint8 manual[GX_FDT_BASE_BYTES],
                              guint8       out[GX_FDT_BASE_BYTES]);
void        gx_fdt_up_base (const guint8 base[GX_FDT_BASE_BYTES],
                            guint16      area_mask,
                            guint16      diff,
                            guint8       out[GX_FDT_BASE_BYTES]);

/* ---- image decode / preprocessing ---- */
/* 14784 packed bytes -> 54 x 176 row-major 12-bit samples. */
void        gx_unpack_image (const guint8 *packed,
                             guint16       out[GX_IMG_PIXELS]);

/* (bg - img) clipped at 0, interior crop to 52 x 174, [p1, p99] stretch,
 * dark ridges (255 - u8).  Matches gx_match_eval.py preprocess_frame(
 * crop_border=True, align4=False, dark_ridges=True). */
void        gx_preprocess (const guint16 img[GX_IMG_PIXELS],
                           const guint16 bg[GX_IMG_PIXELS],
                           guint8        out[GX_FEAT_H * GX_FEAT_W]);

/* Mean of the 52x174 interior of a raw frame (diagnostics). */
double      gx_interior_mean (const guint16 img[GX_IMG_PIXELS]);

/* Fraction of interior pixels whose count dropped by more than
 * @drop_threshold from @ref to @cand (a finger lowers the ADC count). */
double      gx_bg_drop_fraction (const guint16 ref[GX_IMG_PIXELS],
                                 const guint16 cand[GX_IMG_PIXELS],
                                 gint          drop_threshold,
                                 double       *mean_drop);

G_END_DECLS
