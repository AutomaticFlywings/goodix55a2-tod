/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * PSK loading for Goodix 27c6:55a2.
 *
 * Search order:
 *   1. $GOODIX55A2_PSK_PATH (developer / M4 bench testing as a normal user)
 *   2. /etc/goodix-55a2/psk.hex (production, 0600 root:root, read by fprintd)
 *
 * File format: 64 hex characters (surrounding whitespace allowed).
 * The key material is never logged or placed in error messages.
 */
#pragma once

#include <glib.h>
#include "gx_tls.h"

G_BEGIN_DECLS

#define GX_PSK_ENV          "GOODIX55A2_PSK_PATH"
#define GX_PSK_DEFAULT_PATH "/etc/goodix-55a2/psk.hex"

/* On success fills @psk and returns the path used (caller frees). */
gchar *gx_psk_load (guint8   psk[GX_PSK_LEN],
                    GError **error);

G_END_DECLS
