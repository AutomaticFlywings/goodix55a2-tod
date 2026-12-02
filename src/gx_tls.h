/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * TLS 1.2 PSK *server* over OpenSSL memory BIOs for Goodix 27c6:55a2.
 *
 * Translation of proto/goodix_tls.py (hardware verified, rx=4 / tx=2):
 *   host = TLS server, MCU = TLS client (Wbdi.dll sectls.c tls_server_init)
 *   TLS 1.2 only, PSK-AES128-CBC-SHA256 (0x00AE) with @SECLEVEL=0,
 *   SSL_OP_NO_TICKET (PolarSSL 1.3.16 client), identity "Client_identity",
 *   32-byte PSK.
 *
 * No I/O is performed here; the driver moves bytes between the BIOs and the
 * 0xB0 / 0xB2 USB framing.  The PSK is never logged.
 */
#pragma once

#include <glib.h>

G_BEGIN_DECLS

#define GX_PSK_LEN 32

typedef struct _GxTls GxTls;

typedef enum {
  GX_TLS_HS_ERROR = -1,
  GX_TLS_HS_WANT_READ = 0,
  GX_TLS_HS_DONE = 1,
} GxTlsHsResult;

GxTls        *gx_tls_new (const guint8 psk[GX_PSK_LEN],
                          GError      **error);
void          gx_tls_free (GxTls *tls);

gboolean      gx_tls_feed (GxTls        *tls,
                           const guint8 *data,
                           gsize         len,
                           GError      **error);

GxTlsHsResult gx_tls_handshake (GxTls   *tls,
                                GError **error);

/* Pending bytes for the MCU (handshake flights), or NULL if none. */
GBytes       *gx_tls_take_output (GxTls *tls);

/* Decrypt all currently available application data, appending to @out. */
gboolean      gx_tls_read (GxTls      *tls,
                           GByteArray *out,
                           GError    **error);

gboolean      gx_tls_is_established (GxTls *tls);
const char   *gx_tls_cipher_name (GxTls *tls);
const char   *gx_tls_version (GxTls *tls);
gboolean      gx_tls_identity_ok (GxTls *tls);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (GxTls, gx_tls_free)

G_END_DECLS
