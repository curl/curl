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

#include "urldata.h"
#include "cfilters.h"
#include "curl_trc.h"

/* Sending the second request fails once on the reused connection, which then
   works again. The server must only get it on the new connection. */

struct t3459_ctx {
  CURL *curl;
  int requests;
  bool failed;
};

static CURLcode t3459_send(struct Curl_cfilter *cf, struct Curl_easy *data,
                           const uint8_t *buf, size_t len, bool eos,
                           size_t *pnwritten)
{
  struct t3459_ctx *ctx = cf->ctx;

  if(ctx->failed)
    return cf->next->cft->do_send(cf->next, data, buf, len, eos, pnwritten);
  ctx->failed = TRUE;
  *pnwritten = 0;
  return CURLE_SEND_ERROR;
}

static void t3459_destroy(struct Curl_cfilter *cf, struct Curl_easy *data)
{
  (void)cf;
  (void)data;
}

static const struct Curl_cftype t3459_cft = {
  "TEST", 0, CURL_LOG_LVL_NONE,
  t3459_destroy, Curl_cf_def_connect, Curl_cf_def_shutdown,
  Curl_cf_def_adjust_pollset, Curl_cf_def_data_pending, t3459_send,
  Curl_cf_def_recv, Curl_cf_def_cntrl, Curl_cf_def_conn_is_alive,
  Curl_cf_def_conn_keep_alive, Curl_cf_def_query
};

static int t3459_prereq(void *clientp, char *remote_ip, char *local_ip,
                        int remote_port, int local_port)
{
  struct t3459_ctx *ctx = clientp;
  (void)remote_ip;
  (void)local_ip;
  (void)remote_port;
  (void)local_port;

  if(++ctx->requests == 2) {
    struct Curl_easy *data = ctx->curl;
    struct Curl_cfilter **anchor = &data->conn->chain.cf;
    struct Curl_cfilter *cf;

    if(Curl_cf_create(&cf, &t3459_cft, ctx))
      return CURL_PREREQFUNC_ABORT;
    /* right above the socket, so that it also is below TLS */
    while((*anchor)->next)
      anchor = &(*anchor)->next;
    cf->chain = (*anchor)->chain;
    cf->connected = TRUE;
    cf->next = *anchor;
    *anchor = cf;
  }
  return CURL_PREREQFUNC_OK;
}

static CURLcode test_unit3459(const char *arg)
{
  struct t3459_ctx ctx;
  CURL *curl;
  CURLcode result;

  memset(&ctx, 0, sizeof(ctx));
  global_init(CURL_GLOBAL_ALL);
  curl = curl_easy_init();
  abort_unless(curl, "creating handle");
  ctx.curl = curl;

  curl_easy_setopt(curl, CURLOPT_URL, arg);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "hello");
  curl_easy_setopt(curl, CURLOPT_PREREQFUNCTION, t3459_prereq);
  curl_easy_setopt(curl, CURLOPT_PREREQDATA, &ctx);
  /* shorter than the 60 seconds curl waits for a server response */
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
  curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  result = curl_easy_perform(curl);
  fail_unless(!result, "first request");
  result = curl_easy_perform(curl);
  fail_unless(!result, "second request");
  fail_unless(ctx.failed, "sending failed once");

unit_test_abort:
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  return (CURLcode)unitfail;
}
