/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * PSK loading (see gx_psk.h).
 */
#include "gx_psk.h"
#include "gx_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/crypto.h>

#define GX_PSK_FILE_MAX 256

static int
hexval (char c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

static gboolean
read_psk_file (const char *path, guint8 psk[GX_PSK_LEN], GError **error)
{
  char buf[GX_PSK_FILE_MAX + 1];
  struct stat st;
  ssize_t n;
  gsize len = 0, start, end;
  gboolean ok = FALSE;
  int fd;

  fd = open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    {
      int e = errno;

      g_set_error (error, G_FILE_ERROR, g_file_error_from_errno (e),
                   "Cannot open PSK file %s: %s", path, g_strerror (e));
      return FALSE;
    }

  if (fstat (fd, &st) != 0 || !S_ISREG (st.st_mode))
    {
      g_set_error (error, G_FILE_ERROR, G_FILE_ERROR_INVAL,
                   "PSK path %s is not a regular file", path);
      close (fd);
      return FALSE;
    }

  if (st.st_mode & (S_IRWXG | S_IRWXO))
    g_warning ("goodix55a2: PSK file %s is accessible by group/others "
               "(mode %04o); it should be 0600", path,
               (unsigned) (st.st_mode & 07777));

  while (len < GX_PSK_FILE_MAX)
    {
      n = read (fd, buf + len, GX_PSK_FILE_MAX - len);
      if (n < 0 && errno == EINTR)
        continue;
      if (n <= 0)
        break;
      len += (gsize) n;
    }
  close (fd);

  start = 0;
  end = len;
  while (start < end && g_ascii_isspace (buf[start]))
    start++;
  while (end > start && g_ascii_isspace (buf[end - 1]))
    end--;

  if (end - start != GX_PSK_LEN * 2)
    {
      g_set_error (error, G_FILE_ERROR, G_FILE_ERROR_INVAL,
                   "PSK file %s must contain exactly %d hex characters",
                   path, GX_PSK_LEN * 2);
      goto out;
    }

  for (int i = 0; i < GX_PSK_LEN; i++)
    {
      int hi = hexval (buf[start + 2 * i]);
      int lo = hexval (buf[start + 2 * i + 1]);

      if (hi < 0 || lo < 0)
        {
          g_set_error (error, G_FILE_ERROR, G_FILE_ERROR_INVAL,
                       "PSK file %s is not valid hex", path);
          OPENSSL_cleanse (psk, GX_PSK_LEN);
          goto out;
        }
      psk[i] = (guint8) ((hi << 4) | lo);
    }
  ok = TRUE;

out:
  OPENSSL_cleanse (buf, sizeof (buf));
  return ok;
}

gchar *
gx_psk_load (guint8 psk[GX_PSK_LEN], GError **error)
{
  const char *env = g_getenv (GX_PSK_ENV);
  const char *path = (env && *env) ? env : GX_PSK_DEFAULT_PATH;

  if (!read_psk_file (path, psk, error))
    return NULL;

  return g_strdup (path);
}
