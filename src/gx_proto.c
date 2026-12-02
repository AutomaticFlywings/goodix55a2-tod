/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Goodix 27c6:55a2 (GF3206 / Realtek RTSEC) protocol helpers.
 * See gx_proto.h.  Translation sources are cited per function.
 */
#include "gx_proto.h"

#include <string.h>

G_DEFINE_QUARK (goodix55a2-proto-error-quark, gx_error)

/* ------------------------------------------------------------------------ */
/* Framing                                                                   */
/* ------------------------------------------------------------------------ */

/* Wbdi.dll CalcChecksum @ 0x1800a3340: (0xAA - (init + sum(data))) & 0xFF */
guint8
gx_checksum (guint8 init, const guint8 *data, gsize len)
{
  guint32 total = init;

  for (gsize i = 0; i < len; i++)
    total += data[i];

  return (guint8) ((0xAA - (total & 0xFF)) & 0xFF);
}

/*
 * Strict allowlist: only the commands exercised by the hardware-verified
 * proto/gx_capture.py sequence.  Persistent Flash / PSK / firmware writes are
 * additionally rejected explicitly so that a future allowlist edit can never
 * re-enable them by accident.
 */
gboolean
gx_cmd_allowed (guint8 cmd, const guint8 *payload, gsize len)
{
  switch (cmd)
    {
    /* PROTOCOL.md §二.2 red line: never, under any condition. */
    case 0xA4:   /* MCU_ERASE_APP */
    case 0xE0:   /* PRESET_PSK_WRITE */
    case 0xF0:   /* WRITE_FIRMWARE */
    case 0xF4:   /* CHECK/UPDATE_FIRMWARE */
    case 0xF8:   /* ERASE_FLASH / IAP */
    case 0xAE:   /* SetEcCtrl / QUERY_MCU_STATE (realtek.c) */
      return FALSE;

    case GX_CMD_RESET:
      /* Only sensor reset; bit1 (0x02) = soft_reset_mcu is forbidden. */
      if (len < 1 || (payload[0] & 0x02) != 0)
        return FALSE;
      return TRUE;

    case GX_CMD_GET_IMAGE:
    case GX_CMD_FDT_DOWN:
    case GX_CMD_FDT_UP:
    case GX_CMD_FDT_MANUAL:
    case GX_CMD_IDLE:
    case GX_CMD_READ_REG:
    case GX_CMD_DOWNLOAD_CONFIG:   /* volatile RAM config, see PROTOCOL.md §9 */
    case GX_CMD_GET_OTP:
    case GX_CMD_GET_FW_VER:
    case GX_CMD_SET_DRV_STATE:
    case GX_CMD_REQ_TLS:
      return TRUE;

    default:
      return FALSE;
    }
}

/* goodix_usb.py encode_cmd_packet / Wbdi.dll realtek.c WriteCmd @ 0x1800aa4fa */
GByteArray *
gx_encode_cmd (guint8 cmd, const guint8 *payload, gsize len, GError **error)
{
  GByteArray *pkt;
  guint16 cmd_len;
  guint16 inner_len;
  guint8 init;
  guint8 hdr[4];
  guint8 ihdr[3];
  guint8 csum;

  if (!gx_cmd_allowed (cmd, payload, len))
    {
      g_set_error (error, GX_ERROR, GX_ERROR_FORBIDDEN,
                   "Command 0x%02x is not on the goodix55a2 allowlist", cmd);
      return NULL;
    }

  if (len > 0xFFFF - 8)
    {
      g_set_error (error, GX_ERROR, GX_ERROR_PROTO, "Payload too large");
      return NULL;
    }

  cmd_len = (guint16) (len + 1);                 /* + trailing checksum */
  init = (guint8) ((cmd + (cmd_len & 0xFF) + (cmd_len >> 8)) & 0xFF);
  csum = gx_checksum (init, payload, len);
  inner_len = (guint16) (3 + len + 1);

  hdr[0] = GX_PACK_CMD;
  hdr[1] = inner_len & 0xFF;
  hdr[2] = inner_len >> 8;
  hdr[3] = (guint8) ((hdr[0] + hdr[1] + hdr[2]) & 0xFF);

  ihdr[0] = cmd;
  ihdr[1] = cmd_len & 0xFF;
  ihdr[2] = cmd_len >> 8;

  pkt = g_byte_array_sized_new (4 + inner_len + GX_USB_CHUNK);
  g_byte_array_append (pkt, hdr, 4);
  g_byte_array_append (pkt, ihdr, 3);
  if (len)
    g_byte_array_append (pkt, payload, len);
  g_byte_array_append (pkt, &csum, 1);

  return pkt;
}

/* goodix_usb.py encode_tls_packet / Wbdi.dll realtek.c WriteTls @ 0x1800aa290 */
GByteArray *
gx_encode_tls (const guint8 *data, gsize len)
{
  GByteArray *pkt;
  guint8 hdr[4];

  g_return_val_if_fail (len <= 0xFFFF, NULL);

  hdr[0] = GX_PACK_TLS;
  hdr[1] = len & 0xFF;
  hdr[2] = (len >> 8) & 0xFF;
  hdr[3] = (guint8) ((hdr[0] + hdr[1] + hdr[2]) & 0xFF);

  pkt = g_byte_array_sized_new (4 + len + GX_USB_CHUNK);
  g_byte_array_append (pkt, hdr, 4);
  g_byte_array_append (pkt, data, len);
  return pkt;
}

/* McuWriteRaw @ 0x1800a74de: 64-byte zero-padded writes */
void
gx_pad_to_chunk (GByteArray *pkt)
{
  gsize rem = pkt->len % GX_USB_CHUNK;

  if (rem)
    {
      guint old = pkt->len;

      g_byte_array_set_size (pkt, old + (GX_USB_CHUNK - rem));
      memset (pkt->data + old, 0, GX_USB_CHUNK - rem);
    }
}

void
gx_packet_clear (GxPacket *pkt)
{
  g_clear_pointer (&pkt->data, g_bytes_unref);
  pkt->pack_flags = 0;
  pkt->cmd = 0;
}

/* goodix_usb.py GoodixUsbTransport.recv_packet (minus the USB reads) */
GxParseResult
gx_parse_packet (GByteArray *rx, GxPacket *out, GError **error)
{
  guint skip = 0;
  guint8 flags, hsum, type;
  guint16 plen;
  const guint8 *p;

  gx_packet_clear (out);

  /* The MCU zero-pads its writes to 64B; a packet never starts with 0x00. */
  while (skip < rx->len && rx->data[skip] == 0x00)
    skip++;
  if (skip)
    g_byte_array_remove_range (rx, 0, skip);

  if (rx->len < 4)
    return GX_PARSE_NEED_MORE;

  flags = rx->data[0];
  plen = (guint16) (rx->data[1] | (rx->data[2] << 8));
  hsum = rx->data[3];
  type = (flags >> 4) & 0x0F;

  if (type != 0xA && type != 0xB)
    {
      g_set_error (error, GX_ERROR, GX_ERROR_PROTO,
                   "Invalid outer pack_flags 0x%02x", flags);
      g_byte_array_set_size (rx, 0);
      return GX_PARSE_ERROR;
    }

  if (((flags + (plen & 0xFF) + (plen >> 8)) & 0xFF) != hsum)
    {
      g_set_error (error, GX_ERROR, GX_ERROR_PROTO,
                   "Outer header checksum mismatch (flags 0x%02x)", flags);
      g_byte_array_set_size (rx, 0);
      return GX_PARSE_ERROR;
    }

  if (rx->len < 4u + plen)
    return GX_PARSE_NEED_MORE;

  p = rx->data + 4;
  out->pack_flags = flags;

  if (type == 0xB)
    {
      if ((flags >> 1) & 1)
        {
          /* 0xB2: 9-byte sub-header before the TLS record (_RecvTlsPackage) */
          if (plen < 9)
            {
              g_set_error (error, GX_ERROR, GX_ERROR_PROTO,
                           "Short 0xB2 packet (%u bytes)", plen);
              g_byte_array_remove_range (rx, 0, 4 + plen);
              return GX_PARSE_ERROR;
            }
          out->cmd = p[1];
          out->data = g_bytes_new (p + 9, plen - 9);
        }
      else
        {
          out->cmd = 0;
          out->data = g_bytes_new (p, plen);
        }
    }
  else
    {
      guint16 cmd_len;
      const guint8 *body;

      if (plen < 4)
        {
          g_set_error (error, GX_ERROR, GX_ERROR_PROTO,
                       "Short 0xA0 payload (%u bytes)", plen);
          g_byte_array_remove_range (rx, 0, 4 + plen);
          return GX_PARSE_ERROR;
        }

      out->cmd = p[0] & 0xFE;
      cmd_len = (guint16) (p[1] | (p[2] << 8));
      if (3u + cmd_len > plen)
        {
          g_set_error (error, GX_ERROR, GX_ERROR_PROTO,
                       "Inner cmd_len %u exceeds payload %u", cmd_len, plen);
          g_byte_array_remove_range (rx, 0, 4 + plen);
          return GX_PARSE_ERROR;
        }
      body = p + 3;

      if ((out->cmd >> 4) != 2 && cmd_len >= 1)
        {
          if (body[cmd_len - 1] != 0x88)
            {
              guint8 init = (guint8) ((p[0] + p[1] + p[2]) & 0xFF);

              if (gx_checksum (init, body, cmd_len) != 0)
                {
                  g_set_error (error, GX_ERROR, GX_ERROR_PROTO,
                               "Payload checksum mismatch for cmd 0x%02x",
                               out->cmd);
                  g_byte_array_remove_range (rx, 0, 4 + plen);
                  return GX_PARSE_ERROR;
                }
            }
          out->data = g_bytes_new (body, cmd_len - 1);
        }
      else
        {
          out->data = g_bytes_new (body, cmd_len);
        }
    }

  g_byte_array_remove_range (rx, 0, 4 + plen);
  return GX_PARSE_OK;
}

/* Wbdi.dll @ 0x1800551f0 */
void
gx_word_swap16 (guint8 *data, gsize len)
{
  for (gsize i = 0; i + 1 < len; i += 2)
    {
      guint8 t = data[i];

      data[i] = data[i + 1];
      data[i + 1] = t;
    }
}

/* ------------------------------------------------------------------------ */
/* CRC-32/MPEG-2 (Wbdi.dll @ 0x1800c73d0 / 0x1800c7480)                      */
/* ------------------------------------------------------------------------ */

static guint32 crc_table[256];
static gsize crc_table_init = 0;

static void
crc_table_build (void)
{
  for (guint32 i = 0; i < 256; i++)
    {
      guint32 c = i << 24;

      for (int k = 0; k < 8; k++)
        c = (c & 0x80000000u) ? ((c << 1) ^ 0x04C11DB7u) : (c << 1);
      crc_table[i] = c;
    }
}

guint32
gx_crc32_mpeg2 (const guint8 *data, gsize len)
{
  guint32 crc = 0xFFFFFFFFu;

  if (g_once_init_enter (&crc_table_init))
    {
      crc_table_build ();
      g_once_init_leave (&crc_table_init, 1);
    }

  for (gsize i = 0; i < len; i++)
    crc = crc_table[((crc >> 24) ^ data[i]) & 0xFF] ^ (crc << 8);

  return crc;
}

gboolean
gx_image_crc_ok (const guint8 *img, gsize len, guint32 *calc, guint32 *expected)
{
  const guint8 *t;
  guint32 c, e;

  if (len < 5)
    return FALSE;

  c = gx_crc32_mpeg2 (img, len - 4);
  t = img + len - 4;
  /* Exact assembly @ 0x1800c7439-0x1800c746d */
  e = ((guint32) t[2] << 24) | ((guint32) t[3] << 16) |
      ((guint32) t[0] << 8) | (guint32) t[1];

  if (calc)
    *calc = c;
  if (expected)
    *expected = e;
  return c == e;
}

/* ------------------------------------------------------------------------ */
/* GF3206 config / OTP / FDT                                                 */
/* ------------------------------------------------------------------------ */

/* Exact 256-byte default GF3206 chip config (Wbdi.dll @ 0x18022e6d0) */
const guint8 gx_gf3206_default_config[GX_CONFIG_BYTES] = {
  0x30, 0x11, 0x60, 0x71, 0x2c, 0x9d, 0x2c, 0xc9, 0x1c, 0xe5, 0x18, 0xfd, 0x00, 0xfd, 0x00, 0xfd,
  0x03, 0xba, 0x00, 0x00, 0x80, 0xca, 0x00, 0x06, 0x00, 0x84, 0x00, 0xbe, 0xb2, 0x86, 0x00, 0xc5,
  0xb9, 0x88, 0x00, 0xb5, 0xad, 0x8a, 0x00, 0x9d, 0x95, 0x8c, 0x00, 0x00, 0xbe, 0x8e, 0x00, 0x00,
  0xc5, 0x90, 0x00, 0x00, 0xb5, 0x92, 0x00, 0x00, 0x9d, 0x94, 0x00, 0x00, 0xaf, 0x96, 0x00, 0x00,
  0xbf, 0x98, 0x00, 0x00, 0xb6, 0x9a, 0x00, 0x00, 0xa7, 0xd2, 0x00, 0x00, 0x00, 0xd4, 0x00, 0x00,
  0x00, 0xd6, 0x00, 0x00, 0x00, 0xd8, 0x00, 0x00, 0x00, 0x12, 0x00, 0x03, 0x04, 0xd0, 0x00, 0x00,
  0x00, 0x70, 0x00, 0x00, 0x00, 0x72, 0x00, 0x78, 0x56, 0x74, 0x00, 0x34, 0x12, 0x20, 0x00, 0x10,
  0x40, 0x2a, 0x01, 0x02, 0x00, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x32, 0x00, 0x80, 0x00, 0x01,
  0x04, 0x5c, 0x00, 0x00, 0x01, 0x56, 0x00, 0x30, 0x48, 0x58, 0x00, 0x02, 0x00, 0x32, 0x00, 0x08,
  0x02, 0x66, 0x00, 0x00, 0x02, 0x7c, 0x00, 0x00, 0x38, 0x82, 0x00, 0x80, 0x15, 0x2a, 0x01, 0x82,
  0x03, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x14, 0x00, 0x80, 0x00, 0x01, 0x04, 0x5c, 0x00, 0x00,
  0x01, 0x56, 0x00, 0x0c, 0x24, 0x58, 0x00, 0x05, 0x00, 0x32, 0x00, 0x08, 0x02, 0x66, 0x00, 0x00,
  0x02, 0x7c, 0x00, 0x00, 0x38, 0x82, 0x00, 0x80, 0x15, 0x2a, 0x01, 0x08, 0x00, 0x5c, 0x00, 0x80,
  0x00, 0x54, 0x00, 0x00, 0x01, 0x62, 0x00, 0x38, 0x04, 0x64, 0x00, 0x10, 0x00, 0x66, 0x00, 0x00,
  0x02, 0x7c, 0x00, 0x01, 0x38, 0x2a, 0x01, 0x08, 0x00, 0x5c, 0x00, 0x80, 0x00, 0x52, 0x00, 0x08,
  0x00, 0x54, 0x00, 0x00, 0x01, 0x66, 0x00, 0x00, 0x02, 0x7c, 0x00, 0x01, 0x38, 0x00, 0xba, 0xd8,
};

/* Normalized initial FDT base from GF3206 sec0 regs 0x0084..0x0096 (gf3206.py) */
const guint8 gx_gf3206_fdt_init_base[GX_FDT_BASE_BYTES] = {
  0x80, 0xb2, 0x80, 0xb9, 0x80, 0xad, 0x80, 0x95, 0x80, 0xbe,
  0x80, 0xc5, 0x80, 0xb5, 0x80, 0x9d, 0x80, 0xaf, 0x80, 0xbf,
};

static inline guint16
rd16 (const guint8 *p)
{
  return (guint16) (p[0] | (p[1] << 8));
}

static inline void
wr16 (guint8 *p, guint16 v)
{
  p[0] = v & 0xFF;
  p[1] = v >> 8;
}

/* Wbdi.dll @ 0x1800520d0(cfg, 127): negate(0xA5A5 + sum(uint16_le[0..126])) */
guint16
gx_config_checksum (const guint8 *cfg)
{
  guint16 acc = 0xA5A5;

  for (int off = 0; off < 127 * 2; off += 2)
    acc = (guint16) (acc + rd16 (cfg + off));

  return (guint16) (-(gint32) acc) & 0xFFFF;
}

/* Wbdi.dll @ 0x180051f80 */
static gboolean
patch_config_reg (guint8 *cfg, guint start, guint end, guint16 reg, guint16 val)
{
  for (guint off = start; off + 4 <= end && off + 4 <= GX_CONFIG_BYTES; off += 4)
    {
      if (rd16 (cfg + off) == reg)
        {
          wr16 (cfg + off + 2, val);
          wr16 (cfg + 0xFE, gx_config_checksum (cfg));
          return TRUE;
        }
    }
  return FALSE;
}

/* _MilanFSerGetTcodeAndDiffFromOtp @ 0x180061810 */
void
gx_parse_otp (const guint8 *otp, gsize len, guint16 *tcode, guint16 *diff)
{
  guint8 b16, b17;
  guint32 t, d;

  *tcode = 0;
  *diff = 0;
  if (len < GX_OTP_BYTES)
    return;

  b16 = otp[0x16];
  b17 = otp[0x17];
  if (b16 == 0 || (b16 + b17) != 0xFF)
    return;

  t = (((guint32) b16 >> 4) + 1) << 4;
  d = ((((guint32) (b16 & 0x0F) + 2) * 100) << 8) / t;
  d = (d / 3) >> 4;

  *tcode = t & 0xFFFF;
  *diff = d & 0xFFFF;
}

/* milang.c GetChipConfig @ 0x180067bf0 */
gboolean
gx_build_config (const guint8 *otp, gsize otp_len, guint8 cfg[GX_CONFIG_BYTES],
                 guint16 *tcode, guint16 *diff)
{
  memcpy (cfg, gx_gf3206_default_config, GX_CONFIG_BYTES);
  wr16 (cfg + 0xFE, gx_config_checksum (cfg));

  *tcode = 0;
  *diff = 0;
  if (otp)
    gx_parse_otp (otp, otp_len, tcode, diff);

  if (*tcode > 0)
    {
      /* _MilanFSerModifyImageTcode @ 0x180062000: reg 0x005C in sec4 */
      guint start = cfg[9];
      guint end = start + cfg[10];

      if (!patch_config_reg (cfg, start, end, 0x005C, *tcode))
        return FALSE;
    }

  if (*diff > 0)
    {
      /* _MilanFSerModifyFdtDelta @ 0x180061c30: reg 0x0082 in sec2 */
      guint start = cfg[5];
      guint end = start + cfg[6];
      guint16 val = (guint16) (((guint32) *diff << 8) | 0x0080);

      if (!patch_config_reg (cfg, start, end, 0x0082, val))
        return FALSE;
    }

  return TRUE;
}

/* MilanFSerCalcFdtDownBase -> 0x1800614b0 */
void
gx_fdt_down_base (const guint8 manual[GX_FDT_BASE_BYTES], guint8 out[GX_FDT_BASE_BYTES])
{
  for (int off = 0; off < GX_FDT_BASE_BYTES; off += 2)
    {
      guint32 w = rd16 (manual + off);

      wr16 (out + off, (guint16) ((((w >> 1) << 8) & 0xFF00) | 0x0080));
    }
}

/* MilanFSerCalcFdtUpBase -> 0x180061520 */
void
gx_fdt_up_base (const guint8 base[GX_FDT_BASE_BYTES], guint16 area_mask,
                guint16 diff, guint8 out[GX_FDT_BASE_BYTES])
{
  guint32 delta = diff ? diff : 0x15;
  guint16 inactive;

  for (int off = 0; off < GX_FDT_BASE_BYTES; off += 2)
    {
      guint32 w = rd16 (base + off);

      wr16 (out + off, (guint16) (((((w >> 1) + delta) << 8) & 0xFF00) | 0x0080));
    }

  if (diff)
    inactive = (guint16) (((((guint32) ((gint32) diff - 2)) << 8) & 0xFF00) | 0x0080);
  else
    inactive = 0x1380;

  for (int k = 0; k < GX_FDT_BASE_BYTES / 2; k++)
    if (((area_mask >> k) & 1) == 0)
      wr16 (out + 2 * k, inactive);
}

/* ------------------------------------------------------------------------ */
/* Image decode / preprocessing                                              */
/* ------------------------------------------------------------------------ */

/* Wbdi.dll 0x180055c20 (6B -> 4 px), 0x1800562d0 (56 -> 54 crop),
 * 0x180056da0 ((176, 54) -> (54, 176) transpose) */
void
gx_unpack_image (const guint8 *packed, guint16 out[GX_IMG_PIXELS])
{
  for (int r = 0; r < GX_RAW_ROWS; r++)
    {
      const guint8 *row = packed + r * (GX_RAW_COLS * 3 / 2);

      for (int g = 0; g < GX_RAW_COLS / 4; g++)
        {
          const guint8 *b = row + g * 6;
          guint16 px[4];

          px[0] = (guint16) (((b[0] & 0x0F) << 8) + b[1]);
          px[1] = (guint16) ((b[3] << 4) + (b[0] >> 4));
          px[2] = (guint16) (((b[5] & 0x0F) << 8) + b[2]);
          px[3] = (guint16) ((b[4] << 4) + (b[5] >> 4));

          for (int k = 0; k < 4; k++)
            {
              int c = g * 4 + k;

              if (c < GX_ACTIVE_COLS)
                out[c * GX_IMG_W + r] = px[k];
            }
        }
    }
}

/*
 * numpy.percentile(..., method="linear") on a float32 array whose values are
 * the integers histogrammed in @hist.  Reproduces numpy 2.x _quantile/_lerp
 * arithmetic (float64 virtual index, float32 b - a, float64 lerp).
 */
static double
np_percentile_linear (const guint32 *hist, guint nbins, guint n, double q)
{
  double quant = q / 100.0;
  double vi = ((double) n * quant + (1.0 + quant * -1.0)) - 1.0;
  gint64 prev, next;
  double gamma;
  float a = 0, b = 0, dba;
  guint64 cum = 0;
  gboolean have_a = FALSE;

  if (vi < 0)
    {
      prev = next = 0;
    }
  else if (vi >= (double) (n - 1))
    {
      prev = next = n - 1;
    }
  else
    {
      prev = (gint64) vi;   /* floor, vi >= 0 */
      next = prev + 1;
    }
  gamma = vi - (double) prev;
  if (vi >= (double) (n - 1) || vi < 0)
    gamma = 0.0;

  for (guint v = 0; v < nbins; v++)
    {
      cum += hist[v];
      if (!have_a && cum > (guint64) prev)
        {
          a = (float) v;
          have_a = TRUE;
        }
      if (cum > (guint64) next)
        {
          b = (float) v;
          break;
        }
    }

  dba = b - a;
  if (gamma >= 0.5)
    return (double) b - (double) dba * (1.0 - gamma);
  return (double) a + (double) dba * gamma;
}

#define GX_HIST_BINS 4096

#pragma GCC push_options
#pragma GCC optimize ("fp-contract=off")
void
gx_preprocess (const guint16 img[GX_IMG_PIXELS], const guint16 bg[GX_IMG_PIXELS],
               guint8 out[GX_FEAT_H * GX_FEAT_W])
{
  static const guint n = GX_FEAT_H * GX_FEAT_W;
  guint32 *hist = g_new0 (guint32, GX_HIST_BINS);
  guint16 *diff = g_new (guint16, n);
  double lo, hi, denom;
  float lo_f, den_f;
  guint i = 0;

  for (int r = 1; r < GX_IMG_H - 1; r++)
    for (int c = 1; c < GX_IMG_W - 1; c++)
      {
        gint32 d = (gint32) bg[r * GX_IMG_W + c] - (gint32) img[r * GX_IMG_W + c];

        if (d < 0)
          d = 0;
        if (d >= GX_HIST_BINS)
          d = GX_HIST_BINS - 1;   /* unreachable for 12-bit input */
        diff[i++] = (guint16) d;
        hist[d]++;
      }

  lo = np_percentile_linear (hist, GX_HIST_BINS, n, 1.0);
  hi = np_percentile_linear (hist, GX_HIST_BINS, n, 99.0);
  denom = MAX (hi - lo, 1.0);
  lo_f = (float) lo;
  den_f = (float) denom;

  for (i = 0; i < n; i++)
    {
      volatile float t = (float) diff[i] - lo_f;

      t = t * 255.0f;
      t = t / den_f;
      if (t < 0.0f)
        t = 0.0f;
      if (t > 255.0f)
        t = 255.0f;
      out[i] = (guint8) (255 - (guint8) t);
    }

  g_free (hist);
  g_free (diff);
}
#pragma GCC pop_options

double
gx_interior_mean (const guint16 img[GX_IMG_PIXELS])
{
  double s = 0;

  for (int r = 1; r < GX_IMG_H - 1; r++)
    for (int c = 1; c < GX_IMG_W - 1; c++)
      s += img[r * GX_IMG_W + c];

  return s / (GX_FEAT_H * GX_FEAT_W);
}

double
gx_bg_drop_fraction (const guint16 ref[GX_IMG_PIXELS], const guint16 cand[GX_IMG_PIXELS],
                     gint drop_threshold, double *mean_drop)
{
  guint n = 0;
  double sum = 0;

  for (int r = 1; r < GX_IMG_H - 1; r++)
    for (int c = 1; c < GX_IMG_W - 1; c++)
      {
        gint d = (gint) ref[r * GX_IMG_W + c] - (gint) cand[r * GX_IMG_W + c];

        sum += d;
        n += d > drop_threshold;
      }

  if (mean_drop)
    *mean_drop = sum / (GX_FEAT_H * GX_FEAT_W);
  return (double) n / (GX_FEAT_H * GX_FEAT_W);
}
