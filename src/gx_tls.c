/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * TLS 1.2 PSK server over OpenSSL memory BIOs (see gx_tls.h).
 */
#include "gx_tls.h"
#include "gx_proto.h"

#include <string.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>

#define GX_TLS_IDENTITY  "Client_identity"   /* Wbdi.dll @ 0x18020fca0 */
#define GX_TLS_CIPHERS   "PSK-AES128-CBC-SHA256:@SECLEVEL=0"

struct _GxTls
{
  SSL_CTX *ctx;
  SSL     *ssl;
  BIO     *rbio;    /* MCU -> host (we write, OpenSSL reads) */
  BIO     *wbio;    /* host -> MCU (OpenSSL writes, we read) */
  guint8   psk[GX_PSK_LEN];
  gboolean established;
  gboolean identity_ok;
};

static void
set_ssl_error (GError **error, const char *what)
{
  unsigned long code = ERR_get_error ();
  char buf[256] = { 0 };

  if (code)
    ERR_error_string_n (code, buf, sizeof (buf));
  ERR_clear_error ();
  g_set_error (error, GX_ERROR, GX_ERROR_PROTO, "TLS %s failed%s%s",
               what, code ? ": " : "", code ? buf : "");
}

static unsigned int
psk_server_cb (SSL *ssl, const char *identity, unsigned char *psk,
               unsigned int max_psk_len)
{
  GxTls *self = SSL_get_app_data (ssl);

  if (!self || max_psk_len < GX_PSK_LEN)
    return 0;

  self->identity_ok = (identity != NULL && strcmp (identity, GX_TLS_IDENTITY) == 0);
  if (!self->identity_ok)
    return 0;   /* unknown identity -> handshake fails */

  memcpy (psk, self->psk, GX_PSK_LEN);
  return GX_PSK_LEN;
}

GxTls *
gx_tls_new (const guint8 psk[GX_PSK_LEN], GError **error)
{
  g_autoptr(GxTls) self = g_new0 (GxTls, 1);
  uint64_t opts;

  memcpy (self->psk, psk, GX_PSK_LEN);

  self->ctx = SSL_CTX_new (TLS_server_method ());
  if (!self->ctx)
    {
      set_ssl_error (error, "context creation");
      return NULL;
    }

  if (!SSL_CTX_set_min_proto_version (self->ctx, TLS1_2_VERSION) ||
      !SSL_CTX_set_max_proto_version (self->ctx, TLS1_2_VERSION))
    {
      set_ssl_error (error, "protocol version setup");
      return NULL;
    }

  /* Same option set as Python's ssl.SSLContext(PROTOCOL_TLS_SERVER) plus the
   * explicit OP_NO_TICKET used by proto/goodix_tls.py. */
  opts = (SSL_OP_ALL & ~SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS) |
         SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE |
         SSL_OP_SINGLE_DH_USE | SSL_OP_SINGLE_ECDH_USE |
         SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET;
  SSL_CTX_set_options (self->ctx, opts);

  if (!SSL_CTX_set_cipher_list (self->ctx, GX_TLS_CIPHERS))
    {
      set_ssl_error (error, "cipher setup");
      return NULL;
    }
  SSL_CTX_set_psk_server_callback (self->ctx, psk_server_cb);

  self->ssl = SSL_new (self->ctx);
  if (!self->ssl)
    {
      set_ssl_error (error, "session creation");
      return NULL;
    }
  SSL_set_app_data (self->ssl, self);

  self->rbio = BIO_new (BIO_s_mem ());
  self->wbio = BIO_new (BIO_s_mem ());
  if (!self->rbio || !self->wbio)
    {
      g_clear_pointer (&self->rbio, BIO_free);
      g_clear_pointer (&self->wbio, BIO_free);
      set_ssl_error (error, "BIO creation");
      return NULL;
    }
  /* An empty read BIO must report "retry" rather than EOF. */
  BIO_set_mem_eof_return (self->rbio, -1);
  SSL_set_bio (self->ssl, self->rbio, self->wbio);   /* ssl owns both */
  SSL_set_accept_state (self->ssl);

  return g_steal_pointer (&self);
}

void
gx_tls_free (GxTls *self)
{
  if (!self)
    return;
  if (self->ssl)
    SSL_free (self->ssl);   /* frees the BIOs */
  if (self->ctx)
    SSL_CTX_free (self->ctx);
  OPENSSL_cleanse (self->psk, sizeof (self->psk));
  g_free (self);
}

gboolean
gx_tls_feed (GxTls *self, const guint8 *data, gsize len, GError **error)
{
  gsize off = 0;

  while (off < len)
    {
      int n = BIO_write (self->rbio, data + off, (int) MIN (len - off, (gsize) G_MAXINT));

      if (n <= 0)
        {
          set_ssl_error (error, "BIO write");
          return FALSE;
        }
      off += (gsize) n;
    }
  return TRUE;
}

GxTlsHsResult
gx_tls_handshake (GxTls *self, GError **error)
{
  int ret, err;

  if (self->established)
    return GX_TLS_HS_DONE;

  ret = SSL_do_handshake (self->ssl);
  if (ret == 1)
    {
      self->established = TRUE;
      return GX_TLS_HS_DONE;
    }

  err = SSL_get_error (self->ssl, ret);
  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
    return GX_TLS_HS_WANT_READ;

  set_ssl_error (error, "handshake");
  return GX_TLS_HS_ERROR;
}

GBytes *
gx_tls_take_output (GxTls *self)
{
  size_t pending = BIO_ctrl_pending (self->wbio);
  guint8 *buf;
  int n;

  if (pending == 0)
    return NULL;

  buf = g_malloc (pending);
  n = BIO_read (self->wbio, buf, (int) pending);
  if (n <= 0)
    {
      g_free (buf);
      return NULL;
    }
  return g_bytes_new_take (buf, (gsize) n);
}

gboolean
gx_tls_read (GxTls *self, GByteArray *out, GError **error)
{
  guint8 buf[16384];

  for (;;)
    {
      int n = SSL_read (self->ssl, buf, sizeof (buf));
      int err;

      if (n > 0)
        {
          g_byte_array_append (out, buf, (guint) n);
          continue;
        }

      err = SSL_get_error (self->ssl, n);
      if (err == SSL_ERROR_WANT_READ)
        break;

      if (err == SSL_ERROR_ZERO_RETURN)
        {
          g_set_error (error, GX_ERROR, GX_ERROR_PROTO,
                       "TLS session closed by MCU");
          return FALSE;
        }

      set_ssl_error (error, "read");
      return FALSE;
    }

  OPENSSL_cleanse (buf, sizeof (buf));
  return TRUE;
}

gboolean
gx_tls_is_established (GxTls *self)
{
  return self && self->established;
}

const char *
gx_tls_cipher_name (GxTls *self)
{
  const SSL_CIPHER *c = SSL_get_current_cipher (self->ssl);

  return c ? SSL_CIPHER_get_name (c) : "none";
}

const char *
gx_tls_version (GxTls *self)
{
  return SSL_get_version (self->ssl);
}

gboolean
gx_tls_identity_ok (GxTls *self)
{
  return self->identity_ok;
}
