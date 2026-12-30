/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | | |_) | |
 *                            | (__| |_| |  _ <| |___
 *                             \___|\___/|_| \_\_____|
 *
 * Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
 *
 * This software is licensed as described in the file COPYING, which
 * you should have received as part of this distribution. The terms
 * are also available at https://curl.se/docs/copyright.html.
 *
 * You may opt to use, copy, modify, merge, publish, distribute and/or sell
 * copies of the Software, and permit persons to whom the Software is
 * furnished to do so, under the terms of the COPYING file.
 *
 * This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY
 * KIND, either express or implied.
 *
 * SPDX-License-Identifier: curl
 *
 ***************************************************************************/
#include "unitcheck.h"

#if defined(USE_NGHTTP2) && !defined(CURL_DISABLE_HTTP)
#include "urldata.h"
#include "cfilters.h"
#include "curl_trc.h"
#include "http2.h"
#include "multiif.h"
#include "select.h"
#include "uint-bset.h"
#include "url.h"

#define T2643_SOCK         ((curl_socket_t)3)
#define T2643_FRAME_HD_LEN 9

static const char t2643_request[] =
  "POST http://example.com/ HTTP/1.1\r\n"
  "Host: example.com\r\n"
  "\r\n";

/* SETTINGS, then four times a WINDOW_UPDATE of one byte for stream 3 and one
 * of 1 MB for the connection. At last, SETTINGS with an initial stream window
 * of 128 KB. */
static const unsigned char t2643_reply[] = {
  0, 0, 0, 4, 0, 0, 0, 0, 0,
  0, 0, 4, 8, 0, 0, 0, 0, 3, 0, 0, 0, 1,
  0, 0, 4, 8, 0, 0, 0, 0, 3, 0, 0, 0, 1,
  0, 0, 4, 8, 0, 0, 0, 0, 3, 0, 0, 0, 1,
  0, 0, 4, 8, 0, 0, 0, 0, 3, 0, 0, 0, 1,
  0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0x10, 0, 0,
  0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0
};

struct t2643_input {
  size_t offset;
  size_t available;
};

static bool t2643_pending(struct Curl_cfilter *cf,
                          const struct Curl_easy *data)
{
  struct t2643_input *in = cf->ctx;
  (void)data;
  return in->offset < in->available;
}

static CURLcode t2643_recv(struct Curl_cfilter *cf, struct Curl_easy *data,
                           char *buf, size_t len, size_t *nread)
{
  struct t2643_input *in = cf->ctx;
  (void)data;
  *nread = CURLMIN(len, in->available - in->offset);
  if(!*nread)
    return CURLE_AGAIN;
  memcpy(buf, t2643_reply + in->offset, *nread);
  in->offset += *nread;
  return CURLE_OK;
}

static CURLcode t2643_send(struct Curl_cfilter *cf, struct Curl_easy *data,
                           const uint8_t *buf, size_t len, bool eos,
                           size_t *nwritten)
{
  (void)cf;
  (void)data;
  (void)buf;
  (void)eos;
  *nwritten = len;
  return CURLE_OK;
}

static void t2643_destroy(struct Curl_cfilter *cf, struct Curl_easy *data)
{
  (void)cf;
  (void)data;
}

static const struct Curl_cftype t2643_cft = {
  "TEST", CF_TYPE_IP_CONNECT, CURL_LOG_LVL_NONE,
  t2643_destroy, Curl_cf_def_connect, Curl_cf_def_shutdown,
  Curl_cf_def_adjust_pollset, t2643_pending, t2643_send, t2643_recv,
  Curl_cf_def_cntrl, Curl_cf_def_conn_is_alive, Curl_cf_def_conn_keep_alive,
  Curl_cf_def_query
};

/* Let `reader` receive the next frame and see if `upload` gets to run */
static bool t2643_wakes_upload(struct Curl_cfilter *h2,
                               struct t2643_input *in,
                               struct Curl_easy *reader,
                               struct Curl_easy *upload)
{
  char buf[64];
  size_t nread;
  CURLcode result;

  Curl_uint32_bset_clear(&upload->multi->dirty);
  in->available += T2643_FRAME_HD_LEN + t2643_reply[in->available + 2];
  result = h2->cft->do_recv(h2, reader, buf, sizeof(buf), &nread);
  fail_unless((result == CURLE_AGAIN) && (in->offset == in->available),
              "receiving a frame");
  return Curl_uint32_bset_contains(&upload->multi->dirty, upload->mid);
}

static CURLcode t2643_open_stream(struct Curl_cfilter *h2,
                                  struct Curl_easy *upload)
{
  size_t nwritten;

  upload->state.httpreq = HTTPREQ_POST;
  return h2->cft->do_send(h2, upload, (const uint8_t *)t2643_request,
                          CURL_CSTRLEN(t2643_request), FALSE, &nwritten);
}

static int t2643_poll_flags(struct Curl_cfilter *h2, struct Curl_easy *data)
{
  struct easy_pollset ps;
  int flags = 0;

  Curl_pollset_init(&ps);
  if(!Curl_pollset_add_out(data, &ps, T2643_SOCK) &&
     !h2->cft->adjust_pollset(h2, data, &ps) && ps.n)
    flags = ps.actions[0];
  Curl_pollset_cleanup(&ps);
  return flags;
}
#endif

static CURLcode test_unit2643(const char *arg)
{
#if defined(USE_NGHTTP2) && !defined(CURL_DISABLE_HTTP)
  static const uint8_t body[8192] = { 0 };
  struct Curl_multi *multi = NULL;
  struct Curl_easy *reader = NULL;
  struct Curl_easy *upload = NULL;
  struct Curl_easy *late = NULL;
  struct connectdata *conn = NULL;
  struct Curl_cfilter *lower, *h2;
  struct t2643_input in = { 0, T2643_FRAME_HD_LEN };
  CURLcode result;
  size_t nwritten, sent = 0;

  (void)arg;
  global_init(CURL_GLOBAL_ALL);
  multi = curl_multi_init();
  reader = curl_easy_init();
  upload = curl_easy_init();
  late = curl_easy_init();
  abort_unless(multi && reader && upload && late, "creating handles");
  abort_unless(!curl_multi_add_handle(multi, reader) &&
               !curl_multi_add_handle(multi, upload) &&
               !curl_multi_add_handle(multi, late), "adding transfers");

  conn = curlx_calloc(1, sizeof(*conn));
  abort_unless(conn, "allocating connection");
  conn->cpid = UINT32_MAX;
  conn->created = curlx_now();
  Curl_hash_init(&conn->meta_hash, 1, CURL_HASH_TYPE_BYTES, curl_free);
  Curl_cfchain_init(&conn->chain, conn, TRUE);
  abort_unless(!Curl_cf_create(&lower, &t2643_cft, &in), "creating filter");
  Curl_cfchain_add(&conn->chain, lower);
  conn->chain.sock = T2643_SOCK;
  Curl_attach_connection(reader, conn, TRUE);
  Curl_attach_connection(upload, conn, TRUE);
  Curl_attach_connection(late, conn, TRUE);

  /* An upgrade opens stream 1 for the reader */
  abort_unless(!Curl_http2_upgrade(reader, NULL, 0), "opening HTTP/2 session");
  h2 = conn->chain.cf;

  result = t2643_open_stream(h2, upload);
  abort_unless(!result, "opening stream 3");
  fail_unless(!t2643_wakes_upload(h2, &in, reader, upload),
              "do not wake up when there is nothing to send");

  CURL_REQ_SET_SEND(upload);
  fail_unless(t2643_wakes_upload(h2, &in, reader, upload),
              "wake up when nothing is buffered");
  fail_unless(t2643_poll_flags(h2, upload) == CURL_POLL_OUT,
              "poll for writes while the windows are open");

  while(!result && (sent < 1024 * 1024)) {
    result = h2->cft->do_send(h2, upload, body, sizeof(body), FALSE,
                              &nwritten);
    sent += nwritten;
  }
  abort_unless(result == CURLE_AGAIN, "filling window and buffer");
  fail_unless(t2643_poll_flags(h2, upload) == CURL_POLL_IN,
              "only poll for reads when the connection window is used up");
  fail_unless(t2643_wakes_upload(h2, &in, reader, upload),
              "wake up when data is buffered and there is more to come");

  CURL_REQ_CLEAR_SEND(upload);
  fail_unless(t2643_wakes_upload(h2, &in, reader, upload),
              "wake up when only buffered data is left");

  CURL_REQ_SET_SEND(late);
  fail_unless(t2643_poll_flags(h2, late) & CURL_POLL_OUT,
              "sending a request does not need the window");
  abort_unless(!t2643_open_stream(h2, late), "opening stream 5");
  fail_unless(t2643_poll_flags(h2, late) == CURL_POLL_IN,
              "a new upload has to wait as well");
  fail_unless(t2643_wakes_upload(h2, &in, reader, upload) &&
              Curl_uint32_bset_contains(&multi->dirty, late->mid),
              "wake up all uploads when the connection window opens");
  fail_unless(t2643_poll_flags(h2, late) == CURL_POLL_OUT,
              "poll for writes again");

  fail_unless(t2643_poll_flags(h2, upload) == CURL_POLL_IN,
              "only poll for reads when the stream window is used up");
  fail_unless(t2643_wakes_upload(h2, &in, reader, upload),
              "wake up when SETTINGS open the stream window");

unit_test_abort:
  if(conn) {
    Curl_detach_connection(reader);
    Curl_detach_connection(upload);
    Curl_detach_connection(late);
    Curl_conn_free(multi->admin, conn);
  }
  curl_multi_remove_handle(multi, late);
  curl_multi_remove_handle(multi, upload);
  curl_multi_remove_handle(multi, reader);
  curl_easy_cleanup(late);
  curl_easy_cleanup(upload);
  curl_easy_cleanup(reader);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return (CURLcode)unitfail;
#else
  (void)arg;
  return CURLE_OK;
#endif
}
