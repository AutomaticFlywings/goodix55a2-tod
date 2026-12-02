/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * libfprint-2-tod1 driver for Goodix 27c6:55a2
 * (GF3206 image sensor behind a Realtek RTSEC MCU, TLS 1.2 PSK channel,
 *  host-side SIGFM matching).
 *
 * Protocol: docs/PROTOCOL.md, translated from the hardware-verified Python
 * reference in proto/ (gx_capture.py, goodix_usb.py, goodix_tls.py,
 * gf3206.py).  The driver never sends persistent Flash / PSK / firmware
 * commands (allowlist enforced in gx_proto.c), so the Windows Hello pairing
 * stored in the MCU stays intact.
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at
 * your option) any later version.
 */

#define FP_COMPONENT "goodix55a2"

#include <drivers_api.h>
#include <gmodule.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

#include "gx_proto.h"
#include "gx_psk.h"
#include "gx_tls.h"
#include "sigfm/sigfm.h"

#define GX_ENROLL_STAGES        15      /* PROTOCOL.md §8 recommendation */
#define GX_DEFAULT_THRESHOLD    25      /* PROTOCOL.md §8 recommendation */
#define GX_DEFAULT_MIN_KP       25      /* enroll/verify quality gate */

#define GX_CMD_TIMEOUT_MS       5000    /* goodix_usb.py timeout_ms */
#define GX_USB_OUT_TIMEOUT_MS   5000
#define GX_DRAIN_TIMEOUT_MS     100     /* gx_capture.py drain */
#define GX_DRAIN_MAX            64
#define GX_RX_SIZE              0x10000
#define GX_MAX_DISCARDS         8
#define GX_TLS_MAX_STEPS        20      /* goodix_tls.py handshake */
#define GX_IMG_MAX_PKTS         16      /* goodix_tls.py get_encrypted_image */
#define GX_TLS_SETTLE_MS        20      /* goodix_tls.py time.sleep(0.02) */

/*
 * Finger-free calibration check.  The background frame (0x20) and the FDT
 * manual base (0x36) captured by every init must be taken with nothing on
 * the sensor.  No absolute background level is used (it may drift with the
 * environment); the decision relies on:
 *   1. the 0x36 reply touch_flag (sensor's own FDT): 0x0000 on an empty
 *      sensor in every logged session; 0x03f7 with a resting finger and
 *      still 0x03f7 while half lifted (driver bench run 2026-12-02);
 *   2. per-pixel drop versus the last finger-free frame of this process
 *      (memory only): empty-vs-empty drop <= 27 counts, 0 % of pixels > 150;
 *      pressed: 59.9 %..100 % of pixels drop > 150 (proto/out, 28 presses).
 */
#define GX_BG_PIXEL_DROP        150     /* counts */
#define GX_BG_COVERED_FRAC      0.05    /* > 5 % of pixels dropped => covered */
#define GX_CALIB_RETRY_MS       300
#define GX_CALIB_MAX_RETRIES    40

#define GX_PRINT_FMT            "(uaay)"
#define GX_PRINT_FMT_VERSION    1

struct _FpiDeviceGoodix55a2
{
  FpDevice    parent;

  /* transport */
  GByteArray *rx;
  GxPacket    pkt;
  GBytes     *reply;
  guint8      ack_status;
  guint       drain_count;

  /* TLS */
  GxTls      *tls;
  guint8      psk[GX_PSK_LEN];
  gboolean    psk_loaded;
  GBytes     *tls_out;
  guint       tls_steps;
  guint       tls_rx;
  guint       tls_tx;

  /* sensor state (rebuilt by every init) */
  guint16     tcode;
  guint16     diff;
  guint8      config[GX_CONFIG_BYTES];
  guint8      manual_base[GX_FDT_BASE_BYTES];
  guint8      down_base[GX_FDT_BASE_BYTES];
  guint16     touch_flag;
  guint16     bg[GX_IMG_PIXELS];
  guint16     frame[GX_IMG_PIXELS];
  GByteArray *plain;
  guint       img_pkts;
  gint64      t_init;
  gint64      t_img;
  guint16     manual_touch;      /* touch_flag of the last 0x36 reply */

  /* Last finger-free background, kept in memory ONLY to detect a covered
   * sensor at the next calibration.  It is never subtracted from images:
   * every action uses its own freshly captured background. */
  gboolean    ref_valid;
  guint16     ref_bg[GX_IMG_PIXELS];
  guint       calib_retries;

  /* Finger waits use wait_cancel, which fires on libfprint's cancellation
   * and on system suspend (the action is then parked and resumed). */
  GCancellable *wait_cancel;
  GCancellable *dev_cancel;
  gulong        dev_cancel_id;
  gboolean      suspend_requested;
  gboolean      suspended;

  /* current action */
  gint        enroll_stage;
  GPtrArray  *enroll_frames;   /* SigfmImgInfo* */
  GPtrArray  *gallery;         /* GPtrArray* of SigfmImgInfo*, NULL = unusable */
  gboolean    wait_up;
  gboolean    action_done;
  gboolean    result_reported;
  GError     *action_error;

  /* tunables (bench testing only; production uses the defaults) */
  gint        threshold;
  gint        min_keypoints;
  gchar      *dump_dir;
  guint       dump_seq;
};

G_DECLARE_FINAL_TYPE (FpiDeviceGoodix55a2, fpi_device_goodix55a2, FPI,
                      DEVICE_GOODIX55A2, FpDevice)
G_DEFINE_TYPE (FpiDeviceGoodix55a2, fpi_device_goodix55a2, FP_TYPE_DEVICE)

static GCancellable *
wait_cancellable (FpiDeviceGoodix55a2 *self)
{
  return self->wait_cancel ? self->wait_cancel
                           : fpi_device_get_cancellable (FP_DEVICE (self));
}

static GError *
proto_error_take (GError *e)
{
  GError *out = fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO, "%s",
                                          e ? e->message : "protocol error");

  g_clear_error (&e);
  return out;
}

#define proto_error(...) fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO, __VA_ARGS__)

static void
frames_free (gpointer p)
{
  GPtrArray *a = p;

  if (a)
    g_ptr_array_unref (a);
}

static GPtrArray *
frames_new (void)
{
  return g_ptr_array_new_with_free_func ((GDestroyNotify) sigfm_free_info);
}

/* ======================================================================== */
/* Debug dump (GOODIX55A2_DUMP_DIR, never set for fprintd)                   */
/* ======================================================================== */

static void
dump_file (FpiDeviceGoodix55a2 *self, const char *tag, const char *ext,
           const void *data, gsize len)
{
  g_autofree gchar *name = NULL;
  g_autofree gchar *path = NULL;
  g_autoptr(GError) error = NULL;

  if (!self->dump_dir)
    return;

  name = g_strdup_printf ("%04u_%s.%s", self->dump_seq, tag, ext);
  path = g_build_filename (self->dump_dir, name, NULL);
  if (!g_file_set_contents_full (path, data, len, G_FILE_SET_CONTENTS_CONSISTENT,
                                 0600, &error))
    fp_warn ("dump %s failed: %s", path, error->message);
}

static void
dump_feat_pgm (FpiDeviceGoodix55a2 *self, const char *tag, const guint8 *u8)
{
  g_autoptr(GByteArray) b = NULL;
  g_autofree gchar *hdr = NULL;

  if (!self->dump_dir)
    return;

  hdr = g_strdup_printf ("P5\n%d %d\n255\n", GX_FEAT_W, GX_FEAT_H);
  b = g_byte_array_new ();
  g_byte_array_append (b, (const guint8 *) hdr, strlen (hdr));
  g_byte_array_append (b, u8, GX_FEAT_W * GX_FEAT_H);
  dump_file (self, tag, "pgm", b->data, b->len);
}

/* ======================================================================== */
/* Receive one outer packet (sub-SSM)                                        */
/* ======================================================================== */

typedef struct
{
  guint    timeout_ms;
  gboolean cancellable;
} RecvData;

enum { RECV_TRY, RECV_NUM_STATES };

static void
recv_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  if (error)
    {
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  if (transfer->actual_length > 0)
    g_byte_array_append (self->rx, transfer->buffer, (guint) transfer->actual_length);

  fpi_ssm_jump_to_state (transfer->ssm, RECV_TRY);
}

static void
recv_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  RecvData *rd = fpi_ssm_get_data (ssm);
  GError *error = NULL;
  FpiUsbTransfer *transfer;

  switch (gx_parse_packet (self->rx, &self->pkt, &error))
    {
    case GX_PARSE_OK:
      fpi_ssm_mark_completed (ssm);
      return;

    case GX_PARSE_ERROR:
      fpi_ssm_mark_failed (ssm, proto_error_take (error));
      return;

    case GX_PARSE_NEED_MORE:
    default:
      break;
    }

  transfer = fpi_usb_transfer_new (dev);
  transfer->ssm = ssm;
  fpi_usb_transfer_fill_bulk (transfer, GX_EP_IN, GX_RX_SIZE);
  fpi_usb_transfer_submit (transfer, rd->timeout_ms,
                           rd->cancellable ? wait_cancellable (self) : NULL,
                           recv_cb, NULL);
}

static void
start_recv (FpiSsm *parent, FpDevice *dev, guint timeout_ms, gboolean cancellable)
{
  FpiSsm *child;
  RecvData *rd = g_new0 (RecvData, 1);

  rd->timeout_ms = timeout_ms;
  rd->cancellable = cancellable;
  child = fpi_ssm_new_full (dev, recv_run_state, RECV_NUM_STATES,
                            RECV_NUM_STATES, "goodix55a2-recv");
  fpi_ssm_set_data (child, rd, g_free);
  fpi_ssm_silence_debug (child);
  fpi_ssm_start_subsm (parent, child);
}

/* ======================================================================== */
/* Send a raw packet in 64-byte transfers (sub-SSM)                          */
/* ======================================================================== */

typedef struct
{
  GByteArray *pkt;
  guint       off;
} SendData;

enum { SEND_CHUNK, SEND_NUM_STATES };

static void
send_data_free (gpointer p)
{
  SendData *sd = p;

  if (sd->pkt)
    {
      OPENSSL_cleanse (sd->pkt->data, sd->pkt->len);
      g_byte_array_unref (sd->pkt);
    }
  g_free (sd);
}

static void
send_chunk_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpiSsm *ssm = transfer->ssm;
  SendData *sd = fpi_ssm_get_data (ssm);

  if (error)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  sd->off += GX_USB_CHUNK;
  if (sd->off < sd->pkt->len)
    fpi_ssm_jump_to_state (ssm, SEND_CHUNK);
  else
    fpi_ssm_mark_completed (ssm);
}

static void
send_submit_chunk (FpiSsm *ssm, FpDevice *dev, SendData *sd)
{
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);

  transfer->ssm = ssm;
  transfer->short_is_error = TRUE;
  fpi_usb_transfer_fill_bulk_full (transfer, GX_EP_OUT,
                                   g_memdup2 (sd->pkt->data + sd->off, GX_USB_CHUNK),
                                   GX_USB_CHUNK, g_free);
  fpi_usb_transfer_submit (transfer, GX_USB_OUT_TIMEOUT_MS, NULL, send_chunk_cb, NULL);
}

static void
send_run_state (FpiSsm *ssm, FpDevice *dev)
{
  send_submit_chunk (ssm, dev, fpi_ssm_get_data (ssm));
}

/* Takes ownership of @pkt. */
static void
start_send (FpiSsm *parent, FpDevice *dev, GByteArray *pkt)
{
  SendData *sd = g_new0 (SendData, 1);
  FpiSsm *child;

  gx_pad_to_chunk (pkt);
  sd->pkt = pkt;
  child = fpi_ssm_new_full (dev, send_run_state, SEND_NUM_STATES,
                            SEND_NUM_STATES, "goodix55a2-send");
  fpi_ssm_set_data (child, sd, send_data_free);
  fpi_ssm_silence_debug (child);
  fpi_ssm_start_subsm (parent, child);
}

/* ======================================================================== */
/* Command exchange: 0xA0 command -> ACK (0xB0) -> optional reply (sub-SSM)  */
/* ======================================================================== */

typedef struct
{
  guint8      cmd;
  GByteArray *pkt;
  guint       off;
  gboolean    want_reply;
  guint       reply_timeout_ms;
  gboolean    reply_cancellable;
  guint       discards;
} CmdData;

enum {
  CMD_SEND,
  CMD_RECV_ACK,
  CMD_CHECK_ACK,
  CMD_RECV_REPLY,
  CMD_CHECK_REPLY,
  CMD_NUM_STATES,
};

static void
cmd_data_free (gpointer p)
{
  CmdData *cd = p;

  g_clear_pointer (&cd->pkt, g_byte_array_unref);
  g_free (cd);
}

static void
cmd_send_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpiSsm *ssm = transfer->ssm;
  CmdData *cd = fpi_ssm_get_data (ssm);

  if (error)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  cd->off += GX_USB_CHUNK;
  if (cd->off < cd->pkt->len)
    fpi_ssm_jump_to_state (ssm, CMD_SEND);
  else
    fpi_ssm_next_state (ssm);
}

static void
cmd_discard (FpiSsm *ssm, FpiDeviceGoodix55a2 *self, CmdData *cd, int retry_state,
             const char *what)
{
  gsize len = self->pkt.data ? g_bytes_get_size (self->pkt.data) : 0;

  if (++cd->discards > GX_MAX_DISCARDS)
    {
      fpi_ssm_mark_failed (ssm, proto_error ("Too many unexpected packets while "
                                             "waiting for %s of cmd 0x%02x",
                                             what, cd->cmd));
      return;
    }
  fp_dbg ("Discarding packet flags=0x%02x cmd=0x%02x len=%" G_GSIZE_FORMAT
          " while waiting for %s of cmd 0x%02x",
          self->pkt.pack_flags, self->pkt.cmd, len, what, cd->cmd);
  fpi_ssm_jump_to_state (ssm, retry_state);
}

static void
cmd_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  CmdData *cd = fpi_ssm_get_data (ssm);

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case CMD_SEND:
      {
        FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);

        transfer->ssm = ssm;
        transfer->short_is_error = TRUE;
        fpi_usb_transfer_fill_bulk_full (transfer, GX_EP_OUT,
                                         g_memdup2 (cd->pkt->data + cd->off, GX_USB_CHUNK),
                                         GX_USB_CHUNK, g_free);
        fpi_usb_transfer_submit (transfer, GX_USB_OUT_TIMEOUT_MS, NULL, cmd_send_cb, NULL);
      }
      break;

    case CMD_RECV_ACK:
      start_recv (ssm, dev, GX_CMD_TIMEOUT_MS, FALSE);
      break;

    case CMD_CHECK_ACK:
      {
        gsize len = 0;
        const guint8 *d = NULL;

        if (self->pkt.pack_flags == GX_PACK_CMD && self->pkt.cmd == GX_CMD_ACK)
          d = g_bytes_get_data (self->pkt.data, &len);

        if (!d || len < 2 || d[0] != cd->cmd)
          {
            cmd_discard (ssm, self, cd, CMD_RECV_ACK, "ACK");
            return;
          }

        self->ack_status = d[1];
        if ((d[1] & 0x01) == 0)
          {
            fpi_ssm_mark_failed (ssm, proto_error ("MCU rejected cmd 0x%02x "
                                                   "(ACK status 0x%02x)",
                                                   cd->cmd, d[1]));
            return;
          }

        if (cd->want_reply)
          fpi_ssm_next_state (ssm);
        else
          fpi_ssm_mark_completed (ssm);
      }
      break;

    case CMD_RECV_REPLY:
      start_recv (ssm, dev, cd->reply_timeout_ms, cd->reply_cancellable);
      break;

    case CMD_CHECK_REPLY:
      if (self->pkt.pack_flags != GX_PACK_CMD || self->pkt.cmd == GX_CMD_ACK)
        {
          cmd_discard (ssm, self, cd, CMD_RECV_REPLY, "reply");
          return;
        }
      if (self->pkt.cmd != cd->cmd)
        fp_warn ("Reply to cmd 0x%02x carries cmd 0x%02x", cd->cmd, self->pkt.cmd);

      g_clear_pointer (&self->reply, g_bytes_unref);
      self->reply = g_bytes_ref (self->pkt.data);
      fpi_ssm_mark_completed (ssm);
      break;

    default:
      g_assert_not_reached ();
    }
}

static FpiSsm *
cmd_ssm_new (FpDevice *dev, guint8 cmd, const guint8 *payload, gsize len,
             gboolean want_reply, guint reply_timeout_ms, gboolean reply_cancellable,
             GError **error)
{
  GError *local = NULL;
  GByteArray *pkt;
  CmdData *cd;
  FpiSsm *ssm;

  pkt = gx_encode_cmd (cmd, payload, len, &local);
  if (!pkt)
    {
      *error = proto_error_take (local);
      return NULL;
    }
  gx_pad_to_chunk (pkt);

  cd = g_new0 (CmdData, 1);
  cd->cmd = cmd;
  cd->pkt = pkt;
  cd->want_reply = want_reply;
  cd->reply_timeout_ms = reply_timeout_ms;
  cd->reply_cancellable = reply_cancellable;

  ssm = fpi_ssm_new_full (dev, cmd_run_state, CMD_NUM_STATES, CMD_NUM_STATES,
                          "goodix55a2-cmd");
  fpi_ssm_set_data (ssm, cd, cmd_data_free);
  fpi_ssm_silence_debug (ssm);
  return ssm;
}

static void
start_cmd_full (FpiSsm *parent, FpDevice *dev, guint8 cmd, const guint8 *payload,
                gsize len, gboolean want_reply, guint reply_timeout_ms,
                gboolean reply_cancellable)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  GError *error = NULL;
  FpiSsm *child;

  g_clear_pointer (&self->reply, g_bytes_unref);
  child = cmd_ssm_new (dev, cmd, payload, len, want_reply, reply_timeout_ms,
                       reply_cancellable, &error);
  if (!child)
    {
      fpi_ssm_mark_failed (parent, error);
      return;
    }
  fp_dbg ("-> cmd 0x%02x (%" G_GSIZE_FORMAT " bytes)", cmd, len);
  fpi_ssm_start_subsm (parent, child);
}

static void
start_cmd (FpiSsm *parent, FpDevice *dev, guint8 cmd, const guint8 *payload,
           gsize len, gboolean want_reply)
{
  start_cmd_full (parent, dev, cmd, payload, len, want_reply, GX_CMD_TIMEOUT_MS, FALSE);
}

static const guint8 *
reply_data (FpiDeviceGoodix55a2 *self, gsize *len)
{
  if (!self->reply)
    {
      *len = 0;
      return NULL;
    }
  return g_bytes_get_data (self->reply, len);
}

/* ======================================================================== */
/* Encrypted image capture: 0x20 -> 0xB2 TLS records -> 14788 B (sub-SSM)    */
/* ======================================================================== */

enum {
  IMG_REQ,
  IMG_RECV,
  IMG_STEP,
  IMG_DECODE,
  IMG_NUM_STATES,
};

static void
plain_clear (FpiDeviceGoodix55a2 *self)
{
  if (self->plain)
    {
      OPENSSL_cleanse (self->plain->data, self->plain->len);
      g_byte_array_set_size (self->plain, 0);
    }
}

static void
img_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  static const guint8 get_image[] = { 0x01, 0x00 };

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case IMG_REQ:
      if (!gx_tls_is_established (self->tls))
        {
          fpi_ssm_mark_failed (ssm, proto_error ("TLS session not established"));
          return;
        }
      plain_clear (self);
      self->img_pkts = 0;
      self->t_img = g_get_monotonic_time ();
      start_cmd (ssm, dev, GX_CMD_GET_IMAGE, get_image, sizeof (get_image), FALSE);
      break;

    case IMG_RECV:
      start_recv (ssm, dev, GX_CMD_TIMEOUT_MS, FALSE);
      break;

    case IMG_STEP:
      {
        GError *error = NULL;
        gsize len;
        const guint8 *d;

        if (self->pkt.pack_flags != GX_PACK_TLS_DATA)
          {
            if (++self->img_pkts > GX_IMG_MAX_PKTS)
              {
                fpi_ssm_mark_failed (ssm, proto_error ("No 0xB2 image data received"));
                return;
              }
            fp_dbg ("Discarding packet flags=0x%02x while waiting for image",
                    self->pkt.pack_flags);
            fpi_ssm_jump_to_state (ssm, IMG_RECV);
            return;
          }

        d = g_bytes_get_data (self->pkt.data, &len);
        if (!gx_tls_feed (self->tls, d, len, &error) ||
            !gx_tls_read (self->tls, self->plain, &error))
          {
            fpi_ssm_mark_failed (ssm, proto_error_take (error));
            return;
          }

        if (self->plain->len < GX_TLS_IMAGE_BYTES)
          {
            if (++self->img_pkts >= GX_IMG_MAX_PKTS)
              {
                fpi_ssm_mark_failed (ssm, proto_error ("Image incomplete: %u bytes",
                                                       self->plain->len));
                return;
              }
            fpi_ssm_jump_to_state (ssm, IMG_RECV);
            return;
          }
        fpi_ssm_next_state (ssm);
      }
      break;

    case IMG_DECODE:
      {
        guint32 calc = 0, exp = 0;

        if (self->plain->len != GX_TLS_IMAGE_BYTES)
          {
            fpi_ssm_mark_failed (ssm, proto_error ("Unexpected image length %u "
                                                   "(expected %d)", self->plain->len,
                                                   GX_TLS_IMAGE_BYTES));
            plain_clear (self);
            return;
          }
        if (!gx_image_crc_ok (self->plain->data, self->plain->len, &calc, &exp))
          {
            fpi_ssm_mark_failed (ssm, proto_error ("Image CRC32 mismatch "
                                                   "(calc 0x%08x, expected 0x%08x)",
                                                   calc, exp));
            plain_clear (self);
            return;
          }

        gx_unpack_image (self->plain->data, self->frame);
        plain_clear (self);
        fp_dbg ("Image captured in %.1f ms (CRC32 OK)",
                (g_get_monotonic_time () - self->t_img) / 1000.0);
        fpi_ssm_mark_completed (ssm);
      }
      break;

    default:
      g_assert_not_reached ();
    }
}

static void
start_image (FpiSsm *parent, FpDevice *dev)
{
  FpiSsm *child = fpi_ssm_new_full (dev, img_run_state, IMG_NUM_STATES,
                                    IMG_NUM_STATES, "goodix55a2-image");

  fpi_ssm_start_subsm (parent, child);
}

/* ======================================================================== */
/* Initialization: PROTOCOL.md §7 10-step sequence (sub-SSM)                 */
/* ======================================================================== */

enum {
  INIT_PREPARE,
  INIT_DRAIN,
  INIT_FW_PRE,
  INIT_FW_PRE_CHECK,
  INIT_SENSOR_RESET,
  INIT_SENSOR_RESET_CHECK,
  INIT_CHIP_ID,
  INIT_CHIP_ID_CHECK,
  INIT_OTP,
  INIT_OTP_CHECK,
  INIT_TLS_REQ,
  INIT_TLS_RECV,
  INIT_TLS_STEP,
  INIT_TLS_SEND,
  INIT_TLS_AFTER_SEND,
  INIT_TLS_SETTLE,
  INIT_CONFIG,
  INIT_CONFIG_CHECK,
  INIT_FW_POST,
  INIT_FW_POST_CHECK,
  INIT_DRV_STATE,
  INIT_FDT_MANUAL,
  INIT_FDT_MANUAL_CHECK,
  INIT_BG_CAPTURE,
  INIT_BG_DONE,
  INIT_NUM_STATES,
};

static void
drain_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  if (error)
    {
      if (g_error_matches (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT))
        {
          g_error_free (error);
          fp_dbg ("Drained %u stale IN transfers", self->drain_count);
          fpi_ssm_next_state (transfer->ssm);
          return;
        }
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  if (++self->drain_count > GX_DRAIN_MAX)
    {
      fpi_ssm_mark_failed (transfer->ssm, proto_error ("Device keeps sending data"));
      return;
    }
  fpi_ssm_jump_to_state (transfer->ssm, INIT_DRAIN);
}

static gchar *
fw_string (FpiDeviceGoodix55a2 *self)
{
  gsize len;
  const guint8 *d = reply_data (self, &len);
  gsize n = 0;

  if (!d)
    return g_strdup ("");
  while (n < len && d[n] != 0)
    n++;
  return g_strndup ((const char *) d, n);
}

static void
init_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  static const guint8 zero2[] = { 0x00, 0x00 };
  /* sensor reset only: bit0 reset_sensor | bit2 wait_irq, 20 ms (never bit1) */
  static const guint8 reset_payload[] = { 0x05, 0x14 };
  /* struct.pack("<BHH", 0, 0x0000, 4) */
  static const guint8 chip_id_payload[] = { 0x00, 0x00, 0x00, 0x04, 0x00 };
  static const guint8 drv_state_payload[] = { 0x01, 0x00 };
  gsize len;
  const guint8 *d;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case INIT_PREPARE:
      self->t_init = g_get_monotonic_time ();
      g_byte_array_set_size (self->rx, 0);
      g_clear_pointer (&self->tls, gx_tls_free);
      g_clear_pointer (&self->tls_out, g_bytes_unref);
      plain_clear (self);
      self->drain_count = 0;
      fpi_ssm_next_state (ssm);
      break;

    case INIT_DRAIN:
      {
        FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);

        transfer->ssm = ssm;
        fpi_usb_transfer_fill_bulk (transfer, GX_EP_IN, GX_RX_SIZE);
        fpi_usb_transfer_submit (transfer, GX_DRAIN_TIMEOUT_MS, NULL, drain_cb, NULL);
      }
      break;

    case INIT_FW_PRE:
      start_cmd (ssm, dev, GX_CMD_GET_FW_VER, zero2, sizeof (zero2), TRUE);
      break;

    case INIT_FW_PRE_CHECK:
      {
        g_autofree gchar *fw = fw_string (self);

        fp_info ("Firmware (pre-config): %s (ACK status 0x%02x)", fw, self->ack_status);
        if (!g_str_has_prefix (fw, "GF3206_RTSEC_APP_") &&
            !g_str_has_prefix (fw, "GF3208_RTSEC_APP_"))
          {
            fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                                                "Unsupported firmware '%s'", fw));
            return;
          }
        fpi_ssm_next_state (ssm);
      }
      break;

    case INIT_SENSOR_RESET:
      start_cmd (ssm, dev, GX_CMD_RESET, reset_payload, sizeof (reset_payload), TRUE);
      break;

    case INIT_SENSOR_RESET_CHECK:
      d = reply_data (self, &len);
      if (!d || len < 1 || d[0] != 0x01)
        {
          fpi_ssm_mark_failed (ssm, proto_error ("Sensor reset (0xA2) failed"));
          return;
        }
      fp_dbg ("Sensor reset ok (number %u)", len >= 3 ? (guint) (d[1] | (d[2] << 8)) : 0);
      fpi_ssm_next_state (ssm);
      break;

    case INIT_CHIP_ID:
      start_cmd (ssm, dev, GX_CMD_READ_REG, chip_id_payload, sizeof (chip_id_payload), TRUE);
      break;

    case INIT_CHIP_ID_CHECK:
      {
        guint8 swap[4];
        guint32 u32, chip_id;

        d = reply_data (self, &len);
        if (!d || len < 4)
          {
            fpi_ssm_mark_failed (ssm, proto_error ("Short chip ID reply"));
            return;
          }
        memcpy (swap, d, 4);
        gx_word_swap16 (swap, 4);
        u32 = (guint32) swap[0] | ((guint32) swap[1] << 8) |
              ((guint32) swap[2] << 16) | ((guint32) swap[3] << 24);
        chip_id = u32 >> 8;
        if (chip_id != GX_CHIP_ID_GF3206)
          {
            fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                                                "Chip ID 0x%04x is not GF3206 (0x2208)",
                                                                chip_id));
            return;
          }
        fp_dbg ("Chip ID 0x%04x (GF3206)", chip_id);
        fpi_ssm_next_state (ssm);
      }
      break;

    case INIT_OTP:
      start_cmd (ssm, dev, GX_CMD_GET_OTP, zero2, sizeof (zero2), TRUE);
      break;

    case INIT_OTP_CHECK:
      d = reply_data (self, &len);
      if (len < GX_OTP_BYTES)
        fp_warn ("OTP reply is %" G_GSIZE_FORMAT " bytes; using unpatched config", len);
      if (!gx_build_config (d, len, self->config, &self->tcode, &self->diff))
        {
          fpi_ssm_mark_failed (ssm, proto_error ("GF3206 config OTP patch failed"));
          return;
        }
      fp_dbg ("OTP: tcode=0x%04x diff=0x%04x cfg_csum=0x%04x", self->tcode, self->diff,
              self->config[0xFE] | (self->config[0xFF] << 8));
      fpi_ssm_next_state (ssm);
      break;

    case INIT_TLS_REQ:
      {
        GError *error = NULL;

        self->tls = gx_tls_new (self->psk, &error);
        if (!self->tls)
          {
            fpi_ssm_mark_failed (ssm, proto_error_take (error));
            return;
          }
        self->tls_steps = 0;
        self->tls_rx = 0;
        self->tls_tx = 0;
        /* 0xD0 with a 2-byte payload (Wbdi.dll @ 0x1800a9ccb r9d=2;
         * goodix_tls.py sends 00 00) */
        start_cmd (ssm, dev, GX_CMD_REQ_TLS, zero2, sizeof (zero2), FALSE);
      }
      break;

    case INIT_TLS_RECV:
      start_recv (ssm, dev, GX_CMD_TIMEOUT_MS, FALSE);
      break;

    case INIT_TLS_STEP:
      {
        GError *error = NULL;
        GxTlsHsResult hs;

        if (++self->tls_steps > GX_TLS_MAX_STEPS)
          {
            fpi_ssm_mark_failed (ssm, proto_error ("TLS handshake did not complete"));
            return;
          }
        if (self->pkt.pack_flags != GX_PACK_TLS)
          {
            fp_dbg ("Discarding packet flags=0x%02x cmd=0x%02x during TLS handshake",
                    self->pkt.pack_flags, self->pkt.cmd);
            fpi_ssm_jump_to_state (ssm, INIT_TLS_RECV);
            return;
          }

        self->tls_rx++;
        d = g_bytes_get_data (self->pkt.data, &len);
        if (!gx_tls_feed (self->tls, d, len, &error))
          {
            fpi_ssm_mark_failed (ssm, proto_error_take (error));
            return;
          }

        hs = gx_tls_handshake (self->tls, &error);
        if (hs == GX_TLS_HS_ERROR)
          {
            if (!gx_tls_identity_ok (self->tls))
              fp_warn ("TLS: MCU did not present the expected PSK identity");
            fpi_ssm_mark_failed (ssm, proto_error_take (error));
            return;
          }

        g_clear_pointer (&self->tls_out, g_bytes_unref);
        self->tls_out = gx_tls_take_output (self->tls);
        if (self->tls_out)
          fpi_ssm_next_state (ssm);                       /* INIT_TLS_SEND */
        else if (hs == GX_TLS_HS_DONE)
          fpi_ssm_jump_to_state (ssm, INIT_TLS_SETTLE);
        else
          fpi_ssm_jump_to_state (ssm, INIT_TLS_RECV);
      }
      break;

    case INIT_TLS_SEND:
      {
        g_autoptr(GBytes) out = g_steal_pointer (&self->tls_out);

        d = g_bytes_get_data (out, &len);
        if (len > 0xFFFF)
          {
            fpi_ssm_mark_failed (ssm, proto_error ("TLS flight too large (%" G_GSIZE_FORMAT ")", len));
            return;
          }
        self->tls_tx++;
        start_send (ssm, dev, gx_encode_tls (d, len));
      }
      break;

    case INIT_TLS_AFTER_SEND:
      if (gx_tls_is_established (self->tls))
        fpi_ssm_next_state (ssm);
      else
        fpi_ssm_jump_to_state (ssm, INIT_TLS_RECV);
      break;

    case INIT_TLS_SETTLE:
      fp_dbg ("TLS established: %s %s (rx=%u, tx=%u)", gx_tls_version (self->tls),
              gx_tls_cipher_name (self->tls), self->tls_rx, self->tls_tx);
      fpi_ssm_next_state_delayed (ssm, GX_TLS_SETTLE_MS);
      break;

    case INIT_CONFIG:
      start_cmd (ssm, dev, GX_CMD_DOWNLOAD_CONFIG, self->config, GX_CONFIG_BYTES, TRUE);
      break;

    case INIT_CONFIG_CHECK:
      d = reply_data (self, &len);
      if (!d || len < 1 || d[0] != 0x01)
        {
          fpi_ssm_mark_failed (ssm, proto_error ("GF3206 config download (0x90) failed"));
          return;
        }
      fpi_ssm_next_state (ssm);
      break;

    case INIT_FW_POST:
      start_cmd (ssm, dev, GX_CMD_GET_FW_VER, zero2, sizeof (zero2), TRUE);
      break;

    case INIT_FW_POST_CHECK:
      {
        g_autofree gchar *fw = fw_string (self);

        fp_dbg ("Firmware (post-config): %s (ACK status 0x%02x)", fw, self->ack_status);
        if (!g_str_has_prefix (fw, "GF3206_RTSEC_APP_"))
          {
            fpi_ssm_mark_failed (ssm, proto_error ("Expected GF3206_RTSEC_APP_* after "
                                                   "config download, got '%s'", fw));
            return;
          }
        fpi_ssm_next_state (ssm);
      }
      break;

    case INIT_DRV_STATE:
      start_cmd (ssm, dev, GX_CMD_SET_DRV_STATE, drv_state_payload,
                 sizeof (drv_state_payload), FALSE);
      break;

    case INIT_FDT_MANUAL:
      {
        guint8 payload[2 + GX_FDT_BASE_BYTES] = { 0x0d, 0x01 };

        memcpy (payload + 2, gx_gf3206_fdt_init_base, GX_FDT_BASE_BYTES);
        start_cmd (ssm, dev, GX_CMD_FDT_MANUAL, payload, sizeof (payload), TRUE);
      }
      break;

    case INIT_FDT_MANUAL_CHECK:
      {
        gboolean nonzero = FALSE;
        guint16 irq = 0, touch = 0;

        d = reply_data (self, &len);
        if (d && len >= 4 + GX_FDT_BASE_BYTES)
          {
            irq = d[0] | (d[1] << 8);
            touch = d[2] | (d[3] << 8);
            memcpy (self->manual_base, d + 4, GX_FDT_BASE_BYTES);
          }
        else if (d && len == GX_FDT_BASE_BYTES)
          {
            memcpy (self->manual_base, d, GX_FDT_BASE_BYTES);
          }
        else
          {
            fpi_ssm_mark_failed (ssm, proto_error ("Unexpected FDT manual reply length %"
                                                   G_GSIZE_FORMAT, len));
            return;
          }
        for (int i = 0; i < GX_FDT_BASE_BYTES; i++)
          nonzero |= self->manual_base[i] != 0;
        if (!nonzero)
          {
            fpi_ssm_mark_failed (ssm, proto_error ("FDT manual base is all zero"));
            return;
          }
        self->manual_touch = touch;
        fp_dbg ("FDT manual base: irq=0x%04x touch=0x%04x", irq, touch);
        fpi_ssm_next_state (ssm);
      }
      break;

    case INIT_BG_CAPTURE:
      start_image (ssm, dev);
      break;

    case INIT_BG_DONE:
      /* Candidate only: the action SSM decides whether it is finger-free. */
      memcpy (self->bg, self->frame, sizeof (self->bg));
      self->dump_seq++;
      dump_file (self, "bg", "u16", self->bg, sizeof (self->bg));
      fp_info ("Sensor initialized in %.0f ms (background interior mean %.1f)",
               (g_get_monotonic_time () - self->t_init) / 1000.0,
               gx_interior_mean (self->bg));
      fpi_ssm_mark_completed (ssm);
      break;

    default:
      g_assert_not_reached ();
    }
}

static void
start_init (FpiSsm *parent, FpDevice *dev)
{
  FpiSsm *child = fpi_ssm_new_full (dev, init_run_state, INIT_NUM_STATES,
                                    INIT_NUM_STATES, "goodix55a2-init");

  fpi_ssm_start_subsm (parent, child);
}

/* ======================================================================== */
/* Print (de)serialization: FPI_PRINT_RAW, fpi-data = (u aay)                */
/* ======================================================================== */

static GVariant *
frames_to_variant (GPtrArray *frames)
{
  GVariantBuilder b;

  g_variant_builder_init (&b, G_VARIANT_TYPE ("aay"));
  for (guint i = 0; i < frames->len; i++)
    {
      size_t len = 0;
      unsigned char *buf = sigfm_serialize_binary (g_ptr_array_index (frames, i), &len);

      if (!buf)
        return (g_variant_builder_clear (&b), NULL);
      g_variant_builder_add_value (&b, g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                                                  buf, len, 1));
      sigfm_free_buffer (buf);
    }
  return g_variant_new ("(u@aay)", GX_PRINT_FMT_VERSION, g_variant_builder_end (&b));
}

static GPtrArray *
print_to_frames (FpPrint *print)
{
  g_autoptr(GVariant) data = NULL;
  g_autoptr(GVariant) arr = NULL;
  g_autoptr(GPtrArray) frames = NULL;
  guint32 version = 0;
  GVariantIter iter;
  GVariant *child;

  g_object_get (print, "fpi-data", &data, NULL);
  if (!data || !g_variant_is_of_type (data, G_VARIANT_TYPE (GX_PRINT_FMT)))
    return NULL;

  g_variant_get (data, "(u@aay)", &version, &arr);
  if (version != GX_PRINT_FMT_VERSION)
    return NULL;

  frames = frames_new ();
  g_variant_iter_init (&iter, arr);
  while ((child = g_variant_iter_next_value (&iter)))
    {
      gsize len = 0;
      const guint8 *buf = g_variant_get_fixed_array (child, &len, 1);
      SigfmImgInfo *info = sigfm_deserialize_binary (buf, len);

      g_variant_unref (child);
      if (!info)
        return NULL;
      g_ptr_array_add (frames, info);
    }

  if (frames->len == 0)
    return NULL;
  return g_steal_pointer (&frames);
}

/* Best score of @probe against @frames (early exit at threshold). */
static gint
match_frames (FpiDeviceGoodix55a2 *self, SigfmImgInfo *probe, GPtrArray *frames)
{
  gint best = 0;

  for (guint i = 0; i < frames->len && best < self->threshold; i++)
    {
      gint s = sigfm_match_score (probe, g_ptr_array_index (frames, i), self->threshold);

      if (s > best)
        best = s;
    }
  return best;
}

/* ======================================================================== */
/* Capture action: enroll / verify / identify                                */
/* ======================================================================== */

enum {
  ACT_INIT,
  ACT_CALIB_CHECK,
  ACT_CALIB_IDLE,
  ACT_CALIB_DELAY,
  ACT_WAIT_DOWN,
  ACT_DOWN_DONE,
  ACT_CAPTURE,
  ACT_PROCESS,
  ACT_WAIT_UP,
  ACT_UP_DONE,
  ACT_IDLE,
  ACT_NUM_STATES,
};

static void
on_dev_cancelled (GCancellable *cancellable, gpointer user_data)
{
  FpiDeviceGoodix55a2 *self = user_data;

  if (self->wait_cancel)
    g_cancellable_cancel (self->wait_cancel);
}

static void
wait_cancel_clear (FpiDeviceGoodix55a2 *self)
{
  if (self->dev_cancel)
    {
      g_cancellable_disconnect (self->dev_cancel, self->dev_cancel_id);
      g_clear_object (&self->dev_cancel);
    }
  self->dev_cancel_id = 0;
  g_clear_object (&self->wait_cancel);
}

static void
wait_cancel_setup (FpiDeviceGoodix55a2 *self)
{
  GCancellable *dc = fpi_device_get_cancellable (FP_DEVICE (self));

  wait_cancel_clear (self);
  self->wait_cancel = g_cancellable_new ();
  if (dc)
    {
      self->dev_cancel = g_object_ref (dc);
      self->dev_cancel_id = g_cancellable_connect (dc, G_CALLBACK (on_dev_cancelled),
                                                   self, NULL);
    }
}

static void
action_reset (FpiDeviceGoodix55a2 *self)
{
  self->enroll_stage = 0;
  g_clear_pointer (&self->enroll_frames, g_ptr_array_unref);
  g_clear_pointer (&self->gallery, g_ptr_array_unref);
  self->wait_up = FALSE;
  self->action_done = FALSE;
  self->result_reported = FALSE;
  self->calib_retries = 0;
  g_clear_error (&self->action_error);
}

/*
 * Is the freshly captured calibration (self->bg + self->manual_base) taken
 * with something on the sensor?  See GX_BG_* for the evidence.
 */
static gboolean
calib_covered (FpiDeviceGoodix55a2 *self, GString *why)
{
  gboolean covered = FALSE;

  if (self->manual_touch != 0)
    {
      covered = TRUE;
      g_string_append_printf (why, "FDT touch_flag 0x%04x; ", self->manual_touch);
    }

  if (self->ref_valid)
    {
      double mean_drop = 0;
      double frac = gx_bg_drop_fraction (self->ref_bg, self->bg, GX_BG_PIXEL_DROP, &mean_drop);

      fp_dbg ("Calibration vs reference: mean drop %.1f, %.1f %% pixels dropped > %d",
              mean_drop, frac * 100, GX_BG_PIXEL_DROP);
      if (frac > GX_BG_COVERED_FRAC)
        {
          covered = TRUE;
          g_string_append_printf (why, "%.0f %% of pixels %d+ counts below the last "
                                  "finger-free frame; ", frac * 100, GX_BG_PIXEL_DROP);
        }
    }

  return covered;
}

static void
process_enroll (FpiDeviceGoodix55a2 *self, FpDevice *dev, SigfmImgInfo *probe, gint kp)
{
  gint nr_stages = fp_device_get_nr_enroll_stages (dev);

  if (kp < self->min_keypoints)
    {
      fp_info ("Enroll stage %d: low quality (%d keypoints), retry", self->enroll_stage + 1, kp);
      sigfm_free_info (probe);
      fpi_device_enroll_progress (dev, self->enroll_stage, NULL,
                                  fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
      self->wait_up = TRUE;
      self->action_done = FALSE;
      return;
    }

  g_ptr_array_add (self->enroll_frames, probe);
  self->enroll_stage++;
  fp_info ("Enroll stage %d/%d done (%d keypoints)", self->enroll_stage, nr_stages, kp);
  fpi_device_enroll_progress (dev, self->enroll_stage, NULL, NULL);

  if (self->enroll_stage >= nr_stages)
    {
      self->action_done = TRUE;
      self->wait_up = FALSE;
    }
  else
    {
      self->action_done = FALSE;
      self->wait_up = TRUE;
    }
}

static void
process_verify (FpiDeviceGoodix55a2 *self, FpDevice *dev, SigfmImgInfo *probe, gint kp,
                gint64 t0)
{
  FpiDeviceAction action = fpi_device_get_current_action (dev);

  self->action_done = TRUE;
  self->result_reported = TRUE;

  if (kp < self->min_keypoints)
    {
      fp_info ("Verify: low quality (%d keypoints), retry", kp);
      if (action == FPI_DEVICE_ACTION_VERIFY)
        fpi_device_verify_report (dev, FPI_MATCH_ERROR, NULL,
                                  fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
      else
        fpi_device_identify_report (dev, NULL, NULL,
                                    fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
      self->wait_up = TRUE;
      return;
    }

  if (action == FPI_DEVICE_ACTION_VERIFY)
    {
      GPtrArray *frames = g_ptr_array_index (self->gallery, 0);
      gint best = match_frames (self, probe, frames);
      gboolean ok = best >= self->threshold;

      fp_info ("Verify: score %s%d (threshold %d, %d keypoints, %.1f ms) -> %s",
               ok ? ">=" : "", best, self->threshold, kp,
               (g_get_monotonic_time () - t0) / 1000.0, ok ? "MATCH" : "no match");
      fpi_device_verify_report (dev, ok ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL, NULL, NULL);
      self->wait_up = !ok;
    }
  else
    {
      GPtrArray *prints = NULL;
      FpPrint *match = NULL;
      gint best = 0;

      fpi_device_get_identify_data (dev, &prints);
      for (guint i = 0; i < self->gallery->len && !match; i++)
        {
          GPtrArray *frames = g_ptr_array_index (self->gallery, i);
          gint s;

          if (!frames)
            continue;
          s = match_frames (self, probe, frames);
          best = MAX (best, s);
          if (s >= self->threshold)
            match = g_ptr_array_index (prints, i);
        }

      fp_info ("Identify: best score %s%d (threshold %d, %d keypoints, %.1f ms) -> %s",
               match ? ">=" : "", best, self->threshold, kp,
               (g_get_monotonic_time () - t0) / 1000.0, match ? "MATCH" : "no match");
      fpi_device_identify_report (dev, match, NULL, NULL);
      self->wait_up = (match == NULL);
    }

  sigfm_free_info (probe);
}

static void
action_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  static const guint8 idle_payload[] = { 0x14, 0x00 };
  gsize len;
  const guint8 *d;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ACT_INIT:
      /* Idempotent full init for every action: covers cold boot (GF3208
       * prefix, ACK xx03), deep-sleep RAM retention (GF3206, ACK xx01) and
       * recovery from any previous error (PROTOCOL.md §9). */
      start_init (ssm, dev);
      break;

    case ACT_CALIB_CHECK:
      {
        g_autoptr(GString) why = g_string_new (NULL);

        if (!calib_covered (self, why))
          {
            /* Use this fresh background; remember it only as the detection
             * reference for the next calibration. */
            memcpy (self->ref_bg, self->bg, sizeof (self->ref_bg));
            self->ref_valid = TRUE;
            fpi_ssm_jump_to_state (ssm, ACT_WAIT_DOWN);
            return;
          }

        /* Something rests on the sensor: never calibrate on it and never fall
         * back to an older background.  Wait until it is lifted, then capture
         * a fresh one (idle -> delay -> full init). */
        if (++self->calib_retries > GX_CALIB_MAX_RETRIES)
          {
            fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                                "Sensor stayed covered during "
                                                                "calibration (%s); lift the "
                                                                "finger and try again", why->str));
            return;
          }

        fp_info ("Sensor covered during calibration (%s) -> waiting for the finger "
                 "to lift (attempt %u)", why->str, self->calib_retries);
        fpi_device_report_finger_status (dev, FP_FINGER_STATUS_PRESENT);
        if (self->calib_retries == 1 &&
            fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_ENROLL)
          fpi_device_enroll_progress (dev, self->enroll_stage, NULL,
                                      fpi_device_retry_new (FP_DEVICE_RETRY_REMOVE_FINGER));
        fpi_ssm_next_state (ssm);
      }
      break;

    case ACT_CALIB_IDLE:
      /* back to idle so the retried init follows the verified sequence */
      start_cmd (ssm, dev, GX_CMD_IDLE, idle_payload, sizeof (idle_payload), FALSE);
      break;

    case ACT_CALIB_DELAY:
      if (fpi_device_action_is_cancelled (dev) || self->suspend_requested)
        {
          fpi_ssm_mark_failed (ssm, g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                                         "Operation was cancelled"));
          return;
        }
      fpi_ssm_jump_to_state_delayed (ssm, ACT_INIT, GX_CALIB_RETRY_MS);
      break;

    case ACT_WAIT_DOWN:
      {
        guint8 payload[2 + GX_FDT_BASE_BYTES] = { 0x0c, 0x01 };

        gx_fdt_down_base (self->manual_base, payload + 2);
        fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NEEDED);
        start_cmd_full (ssm, dev, GX_CMD_FDT_DOWN, payload, sizeof (payload), TRUE,
                        0 /* wait forever */, TRUE /* cancellable */);
      }
      break;

    case ACT_DOWN_DONE:
      {
        guint16 irq = 0;

        d = reply_data (self, &len);
        if (d && len >= 4 + GX_FDT_BASE_BYTES)
          {
            irq = d[0] | (d[1] << 8);
            self->touch_flag = d[2] | (d[3] << 8);
            memcpy (self->down_base, d + 4, GX_FDT_BASE_BYTES);
          }
        else if (d && len == GX_FDT_BASE_BYTES)
          {
            self->touch_flag = 0;
            memcpy (self->down_base, d, GX_FDT_BASE_BYTES);
          }
        else
          {
            fpi_ssm_mark_failed (ssm, proto_error ("Unexpected FDT down reply length %"
                                                   G_GSIZE_FORMAT, len));
            return;
          }
        fp_dbg ("Finger down: irq=0x%04x touch_flag=0x%04x", irq, self->touch_flag);
        fpi_device_report_finger_status (dev, FP_FINGER_STATUS_PRESENT);
        fpi_ssm_next_state (ssm);
      }
      break;

    case ACT_CAPTURE:
      start_image (ssm, dev);
      break;

    case ACT_PROCESS:
      {
        guint8 feat[GX_FEAT_H * GX_FEAT_W];
        gint64 t0 = g_get_monotonic_time ();
        SigfmImgInfo *probe;
        gint kp;

        gx_preprocess (self->frame, self->bg, feat);
        self->dump_seq++;
        dump_file (self, "frame", "u16", self->frame, sizeof (self->frame));
        dump_feat_pgm (self, "feat", feat);

        probe = sigfm_extract (feat, GX_FEAT_W, GX_FEAT_H);
        OPENSSL_cleanse (feat, sizeof (feat));
        if (!probe)
          {
            fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                                "Feature extraction failed"));
            return;
          }
        kp = sigfm_keypoints_count (probe);

        if (fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_ENROLL)
          process_enroll (self, dev, probe, kp);
        else
          process_verify (self, dev, probe, kp, t0);

        if (self->wait_up)
          fpi_ssm_next_state (ssm);
        else
          fpi_ssm_jump_to_state (ssm, ACT_UP_DONE);
      }
      break;

    case ACT_WAIT_UP:
      {
        guint8 payload[2 + GX_FDT_BASE_BYTES] = { 0x0e, 0x01 };
        guint16 mask = self->touch_flag ? self->touch_flag : GX_FDT_AREA_MASK_ALL;

        gx_fdt_up_base (self->down_base, mask, self->diff, payload + 2);
        fpi_device_report_finger_status (dev, FP_FINGER_STATUS_PRESENT);
        start_cmd_full (ssm, dev, GX_CMD_FDT_UP, payload, sizeof (payload), TRUE,
                        0 /* wait forever */, TRUE /* cancellable */);
      }
      break;

    case ACT_UP_DONE:
      if (self->wait_up)
        {
          fp_dbg ("Finger up");
          fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NONE);
        }
      if (!self->action_done)
        fpi_ssm_jump_to_state (ssm, ACT_WAIT_DOWN);
      else
        fpi_ssm_next_state (ssm);
      break;

    case ACT_IDLE:
      start_cmd (ssm, dev, GX_CMD_IDLE, idle_payload, sizeof (idle_payload), FALSE);
      break;

    default:
      g_assert_not_reached ();
    }
}

static void
action_finish_inner (FpiDeviceGoodix55a2 *self, GError *error)
{
  FpDevice *dev = FP_DEVICE (self);
  FpiDeviceAction action = fpi_device_get_current_action (dev);

  g_clear_pointer (&self->gallery, g_ptr_array_unref);

  if (error && self->result_reported &&
      (action == FPI_DEVICE_ACTION_VERIFY || action == FPI_DEVICE_ACTION_IDENTIFY))
    {
      /* The match result already went out; a later failure (e.g. cancel
       * while waiting for the finger to lift) must not override it. */
      fp_dbg ("Ignoring post-result error: %s", error->message);
      g_clear_error (&error);
    }

  if (error)
    {
      g_clear_pointer (&self->enroll_frames, g_ptr_array_unref);
      fpi_device_action_error (dev, error);
      return;
    }

  switch (action)
    {
    case FPI_DEVICE_ACTION_ENROLL:
      {
        FpPrint *print = NULL;
        GVariant *data;

        fpi_device_get_enroll_data (dev, &print);
        data = frames_to_variant (self->enroll_frames);
        g_clear_pointer (&self->enroll_frames, g_ptr_array_unref);
        if (!data)
          {
            fpi_device_enroll_complete (dev, NULL,
                                        fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                                  "Template serialization failed"));
            return;
          }
        fpi_print_set_type (print, FPI_PRINT_RAW);
        g_object_set (print, "fpi-data", data, NULL);
        fpi_device_enroll_complete (dev, g_object_ref (print), NULL);
      }
      break;

    case FPI_DEVICE_ACTION_VERIFY:
      fpi_device_verify_complete (dev, NULL);
      break;

    case FPI_DEVICE_ACTION_IDENTIFY:
      fpi_device_identify_complete (dev, NULL);
      break;

    default:
      g_assert_not_reached ();
    }
}

static void
action_finish (FpiDeviceGoodix55a2 *self, GError *error)
{
  wait_cancel_clear (self);
  self->suspended = FALSE;
  action_finish_inner (self, error);

  /* A suspend request that arrived while the action was ending. */
  if (self->suspend_requested)
    {
      self->suspend_requested = FALSE;
      fpi_device_suspend_complete (FP_DEVICE (self), NULL);
    }
}

static void
suspend_idle_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  if (error)
    {
      fp_dbg ("Idle before suspend failed: %s", error->message);
      g_error_free (error);
    }

  if (self->result_reported)
    {
      /* Only the finger-lift wait was left: the outcome is already out, so
       * end the action now (this also confirms the suspend). */
      fp_info ("System suspend after the result was reported: finishing the action");
      action_finish (self, NULL);
      return;
    }

  /* Park the action; resume() restarts it with a full re-initialization. */
  wait_cancel_clear (self);
  self->suspended = TRUE;
  self->suspend_requested = FALSE;
  fp_info ("Action parked for system suspend");
  fpi_device_suspend_complete (dev, NULL);
}

static void
cleanup_idle_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  if (error)
    {
      fp_dbg ("Idle after error failed: %s", error->message);
      g_error_free (error);
    }
  else
    {
      fp_dbg ("Sensor back to idle after error");
    }
  action_finish (self, g_steal_pointer (&self->action_error));
}

static void
action_ssm_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  static const guint8 idle_payload[] = { 0x14, 0x00 };
  GError *local = NULL;
  FpiSsm *idle;

  if (!error)
    {
      action_finish (self, NULL);
      return;
    }

  if (self->suspend_requested &&
      g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED) &&
      !fpi_device_action_is_cancelled (dev))
    {
      /* Our own cancellation for system suspend: idle the sensor, park. */
      g_error_free (error);
      g_byte_array_set_size (self->rx, 0);
      idle = cmd_ssm_new (dev, GX_CMD_IDLE, idle_payload, sizeof (idle_payload), FALSE,
                          GX_CMD_TIMEOUT_MS, FALSE, &local);
      if (!idle)
        {
          g_clear_error (&local);
          suspend_idle_done (NULL, dev, NULL);
          return;
        }
      fpi_ssm_start (idle, suspend_idle_done);
      return;
    }

  if (!g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
    fp_warn ("Action failed: %s", error->message);

  /* Best-effort: put the sensor back to idle, then report. */
  g_clear_error (&self->action_error);
  self->action_error = error;
  g_byte_array_set_size (self->rx, 0);
  idle = cmd_ssm_new (dev, GX_CMD_IDLE, idle_payload, sizeof (idle_payload), FALSE,
                      GX_CMD_TIMEOUT_MS, FALSE, &local);
  if (!idle)
    {
      g_clear_error (&local);
      action_finish (self, g_steal_pointer (&self->action_error));
      return;
    }
  fpi_ssm_start (idle, cleanup_idle_done);
}

static void
run_action_ssm (FpiDeviceGoodix55a2 *self)
{
  FpiSsm *ssm;

  wait_cancel_setup (self);
  self->calib_retries = 0;
  ssm = fpi_ssm_new_full (FP_DEVICE (self), action_run_state, ACT_NUM_STATES,
                          ACT_NUM_STATES, "goodix55a2-action");
  fpi_ssm_start (ssm, action_ssm_done);
}

static void
start_action (FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  FpiDeviceAction action = fpi_device_get_current_action (dev);

  action_reset (self);

  if (action == FPI_DEVICE_ACTION_ENROLL)
    {
      self->enroll_frames = frames_new ();
    }
  else if (action == FPI_DEVICE_ACTION_VERIFY)
    {
      FpPrint *print = NULL;
      GPtrArray *frames;

      fpi_device_get_verify_data (dev, &print);
      frames = print_to_frames (print);
      if (!frames)
        {
          fpi_device_verify_complete (dev, fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                                     "Print data is not a goodix55a2 template"));
          return;
        }
      self->gallery = g_ptr_array_new_with_free_func (frames_free);
      g_ptr_array_add (self->gallery, frames);
    }
  else if (action == FPI_DEVICE_ACTION_IDENTIFY)
    {
      GPtrArray *prints = NULL;
      guint usable = 0;

      fpi_device_get_identify_data (dev, &prints);
      self->gallery = g_ptr_array_new_with_free_func (frames_free);
      for (guint i = 0; i < prints->len; i++)
        {
          GPtrArray *frames = print_to_frames (g_ptr_array_index (prints, i));

          if (!frames)
            fp_warn ("Skipping gallery print %u: not a goodix55a2 template", i);
          else
            usable++;
          g_ptr_array_add (self->gallery, frames);
        }
      if (usable == 0)
        {
          /* Nothing can match (e.g. fprintd's duplicate check before the
           * first enrollment passes an empty gallery): report "no match"
           * right away instead of an error, and without a capture. */
          fp_info ("Identify: no usable templates in a gallery of %u -> no match", prints->len);
          g_clear_pointer (&self->gallery, g_ptr_array_unref);
          fpi_device_identify_report (dev, NULL, NULL, NULL);
          fpi_device_identify_complete (dev, NULL);
          return;
        }
    }

  run_action_ssm (self);
}

/* Called by libfprint only while enroll/verify/identify is running. */
static void
dev_suspend (FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  fp_info ("System suspend requested during an action");
  self->suspend_requested = TRUE;
  /* Interrupts a finger wait at once; otherwise the action SSM reaches its
   * next wait (< 0.5 s) and stops there. */
  if (self->wait_cancel)
    g_cancellable_cancel (self->wait_cancel);
}

static void
dev_resume (FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  fpi_device_resume_complete (dev, NULL);
  if (!self->suspended)
    return;

  /* The MCU may have lost power (cold state) or kept its RAM config: the
   * action restarts from a full init with a fresh background either way.
   * Enrollment progress and the verify/identify gallery are kept. */
  fp_info ("System resumed: restarting the parked action");
  self->suspended = FALSE;
  run_action_ssm (self);
}

/* ======================================================================== */
/* Open / close                                                              */
/* ======================================================================== */

enum {
  OPEN_DRAIN_PREPARE,
  OPEN_DRAIN,
  OPEN_FW,
  OPEN_FW_CHECK,
  OPEN_NUM_STATES,
};

static void
open_drain_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  if (error)
    {
      if (g_error_matches (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT))
        {
          g_error_free (error);
          fpi_ssm_next_state (transfer->ssm);
          return;
        }
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }
  if (++self->drain_count > GX_DRAIN_MAX)
    {
      fpi_ssm_mark_failed (transfer->ssm, proto_error ("Device keeps sending data"));
      return;
    }
  fpi_ssm_jump_to_state (transfer->ssm, OPEN_DRAIN);
}

static void
open_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  static const guint8 zero2[] = { 0x00, 0x00 };

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case OPEN_DRAIN_PREPARE:
      g_byte_array_set_size (self->rx, 0);
      self->drain_count = 0;
      fpi_ssm_next_state (ssm);
      break;

    case OPEN_DRAIN:
      {
        FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);

        transfer->ssm = ssm;
        fpi_usb_transfer_fill_bulk (transfer, GX_EP_IN, GX_RX_SIZE);
        fpi_usb_transfer_submit (transfer, GX_DRAIN_TIMEOUT_MS, NULL, open_drain_cb, NULL);
      }
      break;

    case OPEN_FW:
      start_cmd (ssm, dev, GX_CMD_GET_FW_VER, zero2, sizeof (zero2), TRUE);
      break;

    case OPEN_FW_CHECK:
      {
        g_autofree gchar *fw = fw_string (self);

        fp_info ("Opened %s (ACK status 0x%02x)", fw, self->ack_status);
        if (!g_str_has_prefix (fw, "GF3206_RTSEC_APP_") &&
            !g_str_has_prefix (fw, "GF3208_RTSEC_APP_"))
          {
            fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                                                "Unsupported firmware '%s'", fw));
            return;
          }
        fpi_ssm_mark_completed (ssm);
      }
      break;

    default:
      g_assert_not_reached ();
    }
}

static void
release_interface (FpiDeviceGoodix55a2 *self)
{
  g_autoptr(GError) error = NULL;

  if (!g_usb_device_release_interface (fpi_device_get_usb_device (FP_DEVICE (self)),
                                       0, 0, &error))
    fp_dbg ("Release interface: %s", error->message);
}

static void
wipe_session (FpiDeviceGoodix55a2 *self)
{
  g_clear_pointer (&self->tls, gx_tls_free);
  g_clear_pointer (&self->tls_out, g_bytes_unref);
  g_clear_pointer (&self->reply, g_bytes_unref);
  gx_packet_clear (&self->pkt);
  plain_clear (self);
  if (self->rx)
    g_byte_array_set_size (self->rx, 0);
  OPENSSL_cleanse (self->psk, sizeof (self->psk));
  self->psk_loaded = FALSE;
  memset (self->bg, 0, sizeof (self->bg));
  memset (self->frame, 0, sizeof (self->frame));
}

static void
open_ssm_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  if (error)
    {
      wipe_session (self);
      release_interface (self);
    }
  fpi_device_open_complete (dev, error);
}

static void
dev_open (FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  g_autofree gchar *psk_path = NULL;
  GError *error = NULL;
  FpiSsm *ssm;

  sigfm_global_init ();

  psk_path = gx_psk_load (self->psk, &error);
  if (!psk_path)
    {
      GError *e = fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                            "TLS PSK unavailable: %s", error->message);

      g_clear_error (&error);
      fpi_device_open_complete (dev, e);
      return;
    }
  self->psk_loaded = TRUE;
  fp_info ("TLS PSK loaded from %s", psk_path);

  if (!g_usb_device_claim_interface (fpi_device_get_usb_device (dev), 0, 0, &error))
    {
      wipe_session (self);
      fpi_device_open_complete (dev, error);
      return;
    }

  ssm = fpi_ssm_new_full (dev, open_run_state, OPEN_NUM_STATES, OPEN_NUM_STATES,
                          "goodix55a2-open");
  fpi_ssm_start (ssm, open_ssm_done);
}

static void
close_idle_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);

  if (error)
    {
      fp_dbg ("Idle on close failed: %s", error->message);
      g_error_free (error);
    }
  else
    {
      fp_dbg ("Sensor idle on close");
    }
  wipe_session (self);
  release_interface (self);
  fpi_device_close_complete (dev, NULL);
}

static void
dev_close (FpDevice *dev)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (dev);
  static const guint8 idle_payload[] = { 0x14, 0x00 };
  GError *error = NULL;
  FpiSsm *ssm;

  g_byte_array_set_size (self->rx, 0);
  ssm = cmd_ssm_new (dev, GX_CMD_IDLE, idle_payload, sizeof (idle_payload), FALSE,
                     GX_CMD_TIMEOUT_MS, FALSE, &error);
  if (!ssm)
    {
      close_idle_done (NULL, dev, error);
      return;
    }
  fpi_ssm_start (ssm, close_idle_done);
}

/* ======================================================================== */
/* GObject                                                                   */
/* ======================================================================== */

static gint
env_int (const char *name, gint def, gint min)
{
  const char *v = g_getenv (name);
  gchar *end = NULL;
  gint64 x;

  if (!v || !*v)
    return def;
  x = g_ascii_strtoll (v, &end, 10);
  if (end == v || *end != '\0' || x < min || x > G_MAXINT)
    {
      g_warning ("goodix55a2: ignoring invalid %s=%s", name, v);
      return def;
    }
  g_message ("goodix55a2: %s=%" G_GINT64_FORMAT " (bench override)", name, x);
  return (gint) x;
}

static void
fpi_device_goodix55a2_init (FpiDeviceGoodix55a2 *self)
{
  const char *dump = g_getenv ("GOODIX55A2_DUMP_DIR");

  self->rx = g_byte_array_sized_new (GX_RX_SIZE);
  self->plain = g_byte_array_sized_new (GX_TLS_IMAGE_BYTES + 64);
  self->threshold = env_int ("GOODIX55A2_THRESHOLD", GX_DEFAULT_THRESHOLD, 1);
  self->min_keypoints = env_int ("GOODIX55A2_MIN_KEYPOINTS", GX_DEFAULT_MIN_KP, 0);
  if (dump && *dump)
    {
      self->dump_dir = g_strdup (dump);
      g_message ("goodix55a2: dumping frames to %s (bench only)", self->dump_dir);
    }
}

static void
fpi_device_goodix55a2_finalize (GObject *object)
{
  FpiDeviceGoodix55a2 *self = FPI_DEVICE_GOODIX55A2 (object);

  wipe_session (self);
  action_reset (self);
  wait_cancel_clear (self);
  g_clear_pointer (&self->rx, g_byte_array_unref);
  g_clear_pointer (&self->plain, g_byte_array_unref);
  g_clear_pointer (&self->dump_dir, g_free);

  G_OBJECT_CLASS (fpi_device_goodix55a2_parent_class)->finalize (object);
}

static const FpIdEntry id_table[] = {
  { .vid = GX_VID, .pid = GX_PID, },
  { .vid = 0, .pid = 0, .driver_data = 0 },
};

static void
fpi_device_goodix55a2_class_init (FpiDeviceGoodix55a2Class *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  GObjectClass *obj_class = G_OBJECT_CLASS (klass);

  obj_class->finalize = fpi_device_goodix55a2_finalize;

  dev_class->id = "goodix55a2";
  dev_class->full_name = "Goodix 27c6:55a2 (GF3206, TLS-PSK, SIGFM)";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = id_table;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->nr_enroll_stages = GX_ENROLL_STAGES;
  dev_class->temp_hot_seconds = -1;

  dev_class->open = dev_open;
  dev_class->close = dev_close;
  dev_class->enroll = start_action;
  dev_class->verify = start_action;
  dev_class->identify = start_action;
  dev_class->suspend = dev_suspend;
  dev_class->resume = dev_resume;

  fpi_device_class_auto_initialize_features (dev_class);
}

/* ======================================================================== */
/* TOD entry points                                                          */
/* ======================================================================== */

G_MODULE_EXPORT const gchar *
g_module_check_init (GModule *module)
{
  /* GType registration and OpenCV static state cannot survive an unload. */
  g_module_make_resident (module);
  return NULL;
}

G_MODULE_EXPORT GType
fpi_tod_shared_driver_get_type (void)
{
  return fpi_device_goodix55a2_get_type ();
}
