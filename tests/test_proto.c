/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Offline cross-check of gx_proto.c / gx_tls.c against fixtures produced by
 * the hardware-verified Python reference (tests/gen_fixtures.py).
 */
#include <glib.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "gx_proto.h"
#include "gx_tls.h"

static const char *fixdir;
static int failures;

#define CHECK(cond, ...) do { \
    if (!(cond)) { failures++; g_printerr ("FAIL %s:%d: ", __FILE__, __LINE__); \
                   g_printerr (__VA_ARGS__); g_printerr ("\n"); } \
  } while (0)

static GBytes *
load (const char *name)
{
  g_autofree gchar *path = g_build_filename (fixdir, name, NULL);
  gchar *data = NULL;
  gsize len = 0;
  g_autoptr(GError) error = NULL;

  if (!g_file_get_contents (path, &data, &len, &error))
    g_error ("cannot read fixture %s: %s", path, error->message);
  return g_bytes_new_take (data, len);
}

static gchar **
load_lines (const char *name)
{
  g_autoptr(GBytes) b = load (name);
  g_autofree gchar *s = g_strndup (g_bytes_get_data (b, NULL), g_bytes_get_size (b));

  g_strstrip (s);
  return g_strsplit (s, "\n", -1);
}

static GByteArray *
unhex (const char *s)
{
  GByteArray *a = g_byte_array_new ();

  if (strcmp (s, "-") == 0)
    return a;
  for (gsize i = 0; s[i] && s[i + 1]; i += 2)
    {
      guint8 b = (guint8) ((g_ascii_xdigit_value (s[i]) << 4) | g_ascii_xdigit_value (s[i + 1]));

      g_byte_array_append (a, &b, 1);
    }
  return a;
}

static void
test_config (void)
{
  g_autoptr(GBytes) def = load ("cfg_default.bin");
  g_autoptr(GBytes) patched = load ("cfg_patched.bin");
  g_autoptr(GBytes) otp = load ("otp.bin");
  g_autoptr(GBytes) init_base = load ("fdt_init_base.bin");
  g_auto(GStrv) meta = load_lines ("cfg_meta.txt");
  guint8 cfg[GX_CONFIG_BYTES];
  guint16 tcode, diff;
  unsigned t, d, cs;

  CHECK (memcmp (g_bytes_get_data (def, NULL), gx_gf3206_default_config, 256) == 0,
         "default config template differs from gf3206.py");
  CHECK (memcmp (g_bytes_get_data (init_base, NULL), gx_gf3206_fdt_init_base, 20) == 0,
         "FDT init base differs from gf3206.py");

  CHECK (gx_build_config (g_bytes_get_data (otp, NULL), 32, cfg, &tcode, &diff),
         "gx_build_config failed");
  sscanf (meta[0], "%x %x %x", &t, &d, &cs);
  CHECK (tcode == t && diff == d, "tcode/diff %04x/%04x != %04x/%04x", tcode, diff, t, d);
  CHECK ((unsigned) (cfg[0xFE] | (cfg[0xFF] << 8)) == cs, "config checksum mismatch");
  CHECK (cs == 0x58e5, "expected documented checksum 0x58e5, fixture has %04x", cs);
  CHECK (memcmp (cfg, g_bytes_get_data (patched, NULL), 256) == 0,
         "patched config differs from gf3206.py");
}

static void
test_otp (void)
{
  g_auto(GStrv) lines = load_lines ("otp.txt");

  for (int i = 0; lines[i]; i++)
    {
      unsigned b16, b17, t, d;
      guint8 otp[32] = { 0 };
      guint16 tc, df;

      sscanf (lines[i], "%x %x %x %x", &b16, &b17, &t, &d);
      otp[0x16] = (guint8) b16;
      otp[0x17] = (guint8) b17;
      gx_parse_otp (otp, 32, &tc, &df);
      CHECK (tc == t && df == d, "OTP %02x/%02x -> %04x/%04x, want %04x/%04x",
             b16, b17, tc, df, t, d);
    }
}

static void
test_crc_unpack (void)
{
  g_autoptr(GBytes) img = load ("crc_image.bin");
  g_autoptr(GBytes) in = load ("unpack_in.bin");
  g_autoptr(GBytes) want = load ("unpack_out.bin");
  g_auto(GStrv) meta = load_lines ("crc_meta.txt");
  guint32 calc = 0, exp = 0;
  unsigned wcalc;
  guint16 out[GX_IMG_PIXELS];
  guint8 corrupt[GX_TLS_IMAGE_BYTES];
  const guint16 *w;

  sscanf (meta[0], "%x", &wcalc);
  CHECK (g_bytes_get_size (img) == GX_TLS_IMAGE_BYTES, "crc fixture size");
  CHECK (gx_image_crc_ok (g_bytes_get_data (img, NULL), g_bytes_get_size (img), &calc, &exp),
         "CRC check failed (calc %08x exp %08x)", calc, exp);
  CHECK (calc == wcalc, "CRC %08x != python %08x", calc, wcalc);

  memcpy (corrupt, g_bytes_get_data (img, NULL), sizeof (corrupt));
  corrupt[1234] ^= 0x10;
  CHECK (!gx_image_crc_ok (corrupt, sizeof (corrupt), NULL, NULL), "corruption undetected");

  gx_unpack_image (g_bytes_get_data (in, NULL), out);
  w = g_bytes_get_data (want, NULL);
  CHECK (memcmp (out, w, sizeof (out)) == 0, "unpack differs from gf3206.py");
}

static void
test_preprocess (void)
{
  const char *kinds[] = { "ridges", "partial", "empty" };

  for (guint k = 0; k < G_N_ELEMENTS (kinds); k++)
    {
      g_autofree gchar *nb = g_strdup_printf ("pre_%s_bg.bin", kinds[k]);
      g_autofree gchar *ni = g_strdup_printf ("pre_%s_img.bin", kinds[k]);
      g_autofree gchar *no = g_strdup_printf ("pre_%s_out.bin", kinds[k]);
      g_autoptr(GBytes) bg = load (nb);
      g_autoptr(GBytes) im = load (ni);
      g_autoptr(GBytes) want = load (no);
      guint8 out[GX_FEAT_H * GX_FEAT_W];
      const guint8 *w = g_bytes_get_data (want, NULL);
      int ndiff = 0, maxd = 0;

      gx_preprocess (g_bytes_get_data (im, NULL), g_bytes_get_data (bg, NULL), out);
      for (int i = 0; i < GX_FEAT_H * GX_FEAT_W; i++)
        {
          int d = abs ((int) out[i] - (int) w[i]);

          ndiff += d != 0;
          maxd = MAX (maxd, d);
        }
      g_print ("preprocess[%s]: %d/%d pixels differ (max |d| = %d)\n",
               kinds[k], ndiff, GX_FEAT_H * GX_FEAT_W, maxd);
      CHECK (ndiff == 0, "preprocess[%s] differs from gx_match_eval.py", kinds[k]);
    }
}

static void
test_fdt (void)
{
  g_auto(GStrv) lines = load_lines ("fdt.txt");

  for (int i = 0; lines[i]; i++)
    {
      g_auto(GStrv) f = g_strsplit (lines[i], " ", -1);
      g_autoptr(GByteArray) manual = unhex (f[0]);
      g_autoptr(GByteArray) down = unhex (f[1]);
      g_autoptr(GByteArray) up = unhex (f[4]);
      unsigned mask = (unsigned) strtoul (f[2], NULL, 16);
      unsigned diff = (unsigned) strtoul (f[3], NULL, 16);
      guint8 out[GX_FDT_BASE_BYTES];

      gx_fdt_down_base (manual->data, out);
      CHECK (memcmp (out, down->data, 20) == 0, "FDT down base line %d", i);
      gx_fdt_up_base (manual->data, (guint16) mask, (guint16) diff, out);
      CHECK (memcmp (out, up->data, 20) == 0, "FDT up base line %d (mask %04x diff %04x)",
             i, mask, diff);
    }
}

static void
test_cmds (void)
{
  g_auto(GStrv) lines = load_lines ("cmds.txt");

  for (int i = 0; lines[i]; i++)
    {
      g_auto(GStrv) f = g_strsplit (lines[i], " ", -1);
      g_autoptr(GByteArray) payload = unhex (f[1]);
      g_autoptr(GByteArray) want = unhex (f[2]);
      g_autoptr(GError) error = NULL;
      g_autoptr(GByteArray) pkt = NULL;
      guint cmd = (guint) strtoul (f[0], NULL, 16);
      g_autoptr(GByteArray) rx = g_byte_array_new ();
      GxPacket p = { 0 };

      pkt = gx_encode_cmd ((guint8) cmd, payload->data, payload->len, &error);
      CHECK (pkt != NULL, "encode 0x%02x failed: %s", cmd, error ? error->message : "?");
      if (!pkt)
        continue;
      CHECK (pkt->len == want->len && memcmp (pkt->data, want->data, want->len) == 0,
             "encoding of cmd 0x%02x differs from goodix_usb.py", cmd);

      /* host->MCU framing parses back with the receive rules */
      g_byte_array_append (rx, pkt->data, pkt->len);
      gx_pad_to_chunk (rx);
      CHECK (gx_parse_packet (rx, &p, &error) == GX_PARSE_OK, "reparse 0x%02x", cmd);
      CHECK (p.cmd == (cmd & 0xFE), "reparsed cmd");
      if ((cmd >> 4) != 2)
        CHECK (g_bytes_get_size (p.data) == payload->len &&
               memcmp (g_bytes_get_data (p.data, NULL), payload->data, payload->len) == 0,
               "reparsed payload 0x%02x", cmd);
      gx_packet_clear (&p);
    }
}

static void
test_safety (void)
{
  const guint8 forbidden[] = { 0xA4, 0xE0, 0xF0, 0xF4, 0xF8, 0xAE, 0xE4, 0x80, 0x92, 0x00 };
  const guint8 reset_mcu[] = { 0x07, 0x14 };
  const guint8 reset_mcu_only[] = { 0x02, 0x14 };
  const guint8 reset_ok[] = { 0x05, 0x14 };

  for (guint i = 0; i < G_N_ELEMENTS (forbidden); i++)
    {
      g_autoptr(GError) error = NULL;
      GByteArray *pkt = gx_encode_cmd (forbidden[i], NULL, 0, &error);

      CHECK (pkt == NULL && g_error_matches (error, GX_ERROR, GX_ERROR_FORBIDDEN),
             "cmd 0x%02x must be refused", forbidden[i]);
      if (pkt)
        g_byte_array_unref (pkt);
    }
  for (guint c = 0; c < 256; c++)
    {
      if (c == 0xA4 || c == 0xE0 || c == 0xF0 || c == 0xF4 || c == 0xF8 || c == 0xAE)
        CHECK (!gx_cmd_allowed ((guint8) c, reset_ok, 2), "0x%02x allowed!", c);
    }
  CHECK (!gx_cmd_allowed (GX_CMD_RESET, reset_mcu, 2), "0xA2 with bit1 allowed");
  CHECK (!gx_cmd_allowed (GX_CMD_RESET, reset_mcu_only, 2), "0xA2 0x02 allowed");
  CHECK (!gx_cmd_allowed (GX_CMD_RESET, NULL, 0), "0xA2 without payload allowed");
  CHECK (gx_cmd_allowed (GX_CMD_RESET, reset_ok, 2), "0xA2 05 14 refused");
}

static GByteArray *
mcu_packet (guint8 cmd, const guint8 *data, gsize len, gboolean csum88)
{
  /* MCU->host 0xA0 packet using the same checksum rule */
  GByteArray *a = g_byte_array_new ();
  guint16 cmd_len = (guint16) (len + 1);
  guint16 n = (guint16) (3 + len + 1);
  guint8 hdr[4] = { 0xA0, n & 0xFF, n >> 8, 0 };
  guint8 ih[3] = { cmd, cmd_len & 0xFF, cmd_len >> 8 };
  guint8 cs;

  hdr[3] = (guint8) (hdr[0] + hdr[1] + hdr[2]);
  cs = csum88 ? 0x88 : gx_checksum ((guint8) (ih[0] + ih[1] + ih[2]), data, len);
  g_byte_array_append (a, hdr, 4);
  g_byte_array_append (a, ih, 3);
  g_byte_array_append (a, data, len);
  g_byte_array_append (a, &cs, 1);
  return a;
}

static void
test_parse (void)
{
  g_autoptr(GByteArray) rx = g_byte_array_new ();
  g_autoptr(GError) error = NULL;
  const guint8 ack[] = { 0xA8, 0x03 };
  const guint8 fw[] = "GF3206_RTSEC_APP_10052";
  guint8 b2[4 + 9 + 5] = { 0xB2, 14, 0, 0, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5 };
  g_autoptr(GByteArray) p1 = mcu_packet (GX_CMD_ACK, ack, sizeof (ack), FALSE);
  g_autoptr(GByteArray) p2 = mcu_packet (GX_CMD_GET_FW_VER, fw, sizeof (fw), TRUE);
  GxPacket p = { 0 };
  guint8 bad[4] = { 0xA0, 0x05, 0x00, 0x00 };
  guint8 cid[4] = { 0x08, 0xa4, 0x00, 0x22 };
  guint32 u;

  b2[3] = (guint8) (b2[0] + b2[1] + b2[2]);

  /* ACK + zero padding + reply + zero padding + B2, delivered in pieces */
  g_byte_array_append (rx, p1->data, p1->len);
  gx_pad_to_chunk (rx);
  g_byte_array_append (rx, p2->data, 10);
  CHECK (gx_parse_packet (rx, &p, &error) == GX_PARSE_OK, "ACK parse");
  CHECK (p.pack_flags == 0xA0 && p.cmd == GX_CMD_ACK, "ACK fields");
  CHECK (g_bytes_get_size (p.data) == 2 &&
         memcmp (g_bytes_get_data (p.data, NULL), ack, 2) == 0, "ACK data");
  CHECK (gx_parse_packet (rx, &p, &error) == GX_PARSE_NEED_MORE, "partial reply");
  g_byte_array_append (rx, p2->data + 10, p2->len - 10);
  gx_pad_to_chunk (rx);
  g_byte_array_append (rx, b2, sizeof (b2));
  CHECK (gx_parse_packet (rx, &p, &error) == GX_PARSE_OK, "0x88 reply parse");
  CHECK (p.cmd == GX_CMD_GET_FW_VER && g_bytes_get_size (p.data) == sizeof (fw), "fw reply");
  CHECK (gx_parse_packet (rx, &p, &error) == GX_PARSE_OK, "B2 parse");
  CHECK (p.pack_flags == 0xB2 && p.cmd == 0x20 && g_bytes_get_size (p.data) == 5, "B2 fields");
  CHECK (rx->len == 0, "rx consumed");

  /* bad header checksum */
  g_byte_array_append (rx, bad, 4);
  CHECK (gx_parse_packet (rx, &p, &error) == GX_PARSE_ERROR, "bad hdr detected");
  g_clear_error (&error);

  /* bad payload checksum */
  {
    g_autoptr(GByteArray) p3 = mcu_packet (GX_CMD_GET_OTP, ack, 2, FALSE);

    p3->data[7] ^= 0x01;
    g_byte_array_append (rx, p3->data, p3->len);
    CHECK (gx_parse_packet (rx, &p, &error) == GX_PARSE_ERROR, "bad csum detected");
    g_clear_error (&error);
  }
  gx_packet_clear (&p);

  /* chip-ID word swap (PROTOCOL.md: 08a40022 -> a4082200 -> 0x2208) */
  gx_word_swap16 (cid, 4);
  u = cid[0] | (cid[1] << 8) | (cid[2] << 16) | ((guint32) cid[3] << 24);
  CHECK ((u >> 8) == GX_CHIP_ID_GF3206, "chip id swap -> 0x%04x", u >> 8);
}

static void
test_bg_drop (void)
{
  const char *kinds[] = { "ridges", "partial", "empty" };
  const double min_frac[] = { 0.5, 0.05, 0.0 };
  const double max_frac[] = { 1.0, 1.0, 0.01 };

  for (guint k = 0; k < G_N_ELEMENTS (kinds); k++)
    {
      g_autofree gchar *nb = g_strdup_printf ("pre_%s_bg.bin", kinds[k]);
      g_autofree gchar *ni = g_strdup_printf ("pre_%s_img.bin", kinds[k]);
      g_autoptr(GBytes) bg = load (nb);
      g_autoptr(GBytes) im = load (ni);
      double mean = 0;
      double same = gx_bg_drop_fraction (g_bytes_get_data (bg, NULL), g_bytes_get_data (bg, NULL), 150, NULL);
      double frac = gx_bg_drop_fraction (g_bytes_get_data (bg, NULL), g_bytes_get_data (im, NULL), 150, &mean);

      g_print ("bg-drop[%s]: %.3f of pixels dropped > 150 (mean drop %.1f)\n", kinds[k], frac, mean);
      CHECK (same == 0.0, "identical frames must give 0");
      CHECK (frac >= min_frac[k] && frac <= max_frac[k], "bg-drop[%s] = %.3f out of range", kinds[k], frac);
    }
}

static void
test_tls_setup (void)
{
  /* Only checks that the OpenSSL context accepts the documented
   * configuration (TLS 1.2, PSK-AES128-CBC-SHA256 @SECLEVEL=0). */
  guint8 dummy[GX_PSK_LEN] = { 0 };
  g_autoptr(GError) error = NULL;
  GxTls *tls = gx_tls_new (dummy, &error);

  CHECK (tls != NULL, "gx_tls_new: %s", error ? error->message : "?");
  if (tls)
    {
      CHECK (gx_tls_handshake (tls, &error) == GX_TLS_HS_WANT_READ, "fresh server wants read");
      CHECK (gx_tls_take_output (tls) == NULL, "server must not speak first");
      gx_tls_free (tls);
    }
}

/* ---- TLS loopback: an OpenSSL PSK client plays the MCU ---- */
#include <openssl/ssl.h>
#include <openssl/err.h>

static const guint8 loop_psk[GX_PSK_LEN] = {
  0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
  0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
};
static const char *loop_identity = "Client_identity";

static unsigned int
client_psk_cb (SSL *ssl, const char *hint, char *identity, unsigned int max_identity_len,
               unsigned char *psk, unsigned int max_psk_len)
{
  g_strlcpy (identity, loop_identity, max_identity_len);
  memcpy (psk, loop_psk, GX_PSK_LEN);
  return GX_PSK_LEN;
}

static void
pump (BIO *from, GByteArray *to)
{
  guint8 buf[4096];
  int n;

  while ((n = BIO_read (from, buf, sizeof (buf))) > 0)
    g_byte_array_append (to, buf, (guint) n);
}

static void
tls_loopback_one (const char *identity, gboolean expect_ok)
{
  g_autoptr(GError) error = NULL;
  GxTls *srv = gx_tls_new (loop_psk, &error);
  SSL_CTX *cctx = SSL_CTX_new (TLS_client_method ());
  SSL *cli;
  BIO *c_in = BIO_new (BIO_s_mem ()), *c_out = BIO_new (BIO_s_mem ());
  gboolean done = FALSE, failed = FALSE;
  guint flights_rx = 0, flights_tx = 0;
  g_autoptr(GByteArray) plain = g_byte_array_new ();
  guint8 *image = g_malloc (GX_TLS_IMAGE_BYTES);

  loop_identity = identity;
  SSL_CTX_set_min_proto_version (cctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version (cctx, TLS1_2_VERSION);
  SSL_CTX_set_cipher_list (cctx, "PSK-AES128-CBC-SHA256:@SECLEVEL=0");
  SSL_CTX_set_psk_client_callback (cctx, client_psk_cb);
  cli = SSL_new (cctx);
  BIO_set_mem_eof_return (c_in, -1);
  SSL_set_bio (cli, c_in, c_out);
  SSL_set_connect_state (cli);

  for (int round = 0; round < 20 && !done && !failed; round++)
    {
      g_autoptr(GByteArray) c2s = g_byte_array_new ();
      g_autoptr(GBytes) s2c = NULL;
      GxTlsHsResult hs;

      SSL_do_handshake (cli);
      pump (c_out, c2s);
      if (c2s->len)
        {
          flights_rx++;
          gx_tls_feed (srv, c2s->data, c2s->len, NULL);
        }
      hs = gx_tls_handshake (srv, &error);
      if (hs == GX_TLS_HS_ERROR)
        {
          failed = TRUE;
          break;
        }
      s2c = gx_tls_take_output (srv);
      if (s2c)
        {
          flights_tx++;
          BIO_write (c_in, g_bytes_get_data (s2c, NULL), (int) g_bytes_get_size (s2c));
        }
      if (hs == GX_TLS_HS_DONE && SSL_do_handshake (cli) == 1)
        done = TRUE;
    }

  if (!expect_ok)
    {
      CHECK (failed && !done, "handshake with identity '%s' must fail", identity);
      CHECK (!gx_tls_identity_ok (srv), "identity flag");
    }
  else
    {
      g_autoptr(GByteArray) rec = g_byte_array_new ();

      CHECK (done, "TLS loopback handshake failed: %s", error ? error->message : "?");
      CHECK (strcmp (gx_tls_cipher_name (srv), "PSK-AES128-CBC-SHA256") == 0,
             "cipher %s", gx_tls_cipher_name (srv));
      CHECK (strcmp (gx_tls_version (srv), "TLSv1.2") == 0, "version %s", gx_tls_version (srv));
      g_print ("tls loopback: %s %s, client flights=%u server flights=%u\n",
               gx_tls_version (srv), gx_tls_cipher_name (srv), flights_rx, flights_tx);

      for (int i = 0; i < GX_TLS_IMAGE_BYTES; i++)
        image[i] = (guint8) (i * 7 + 3);
      CHECK (SSL_write (cli, image, GX_TLS_IMAGE_BYTES) == GX_TLS_IMAGE_BYTES, "client write");
      pump (c_out, rec);
      /* deliver in two halves like split USB transfers */
      gx_tls_feed (srv, rec->data, rec->len / 2, NULL);
      CHECK (gx_tls_read (srv, plain, &error), "read 1: %s", error ? error->message : "");
      gx_tls_feed (srv, rec->data + rec->len / 2, rec->len - rec->len / 2, NULL);
      CHECK (gx_tls_read (srv, plain, &error), "read 2: %s", error ? error->message : "");
      CHECK (plain->len == GX_TLS_IMAGE_BYTES && memcmp (plain->data, image, plain->len) == 0,
             "decrypted %u bytes", plain->len);
    }

  g_free (image);
  SSL_free (cli);
  SSL_CTX_free (cctx);
  gx_tls_free (srv);
}

static void
test_tls_loopback (void)
{
  tls_loopback_one ("Client_identity", TRUE);
  tls_loopback_one ("Wrong_identity", FALSE);
  ERR_clear_error ();
}

int
main (int argc, char **argv)
{
  fixdir = argc > 1 ? argv[1] : "tests/fixtures";

  test_tls_loopback ();

  test_safety ();
  test_config ();
  test_otp ();
  test_crc_unpack ();
  test_preprocess ();
  test_fdt ();
  test_cmds ();
  test_parse ();
  test_tls_setup ();
  test_bg_drop ();

  if (failures)
    {
      g_printerr ("%d check(s) failed\n", failures);
      return 1;
    }
  g_print ("all gx_proto checks passed\n");
  return 0;
}
