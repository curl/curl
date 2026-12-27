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
#include "sendf.h"

#define T3309_LEN    (4 * 1024 * 1024)
#define T3309_ROUNDS 20 /* more in total than the pause buffer can hold */

struct t3309_ctx {
  const char *body;
  size_t taken;    /* number of bytes the callback accepted */
  size_t pause_at; /* pause when this much was accepted */
};

static size_t t3309_write_cb(char *ptr, size_t size, size_t nmemb,
                             void *userp)
{
  struct t3309_ctx *ctx = userp;
  size_t len = size * nmemb;

  if(ctx->taken == ctx->pause_at) {
    /* pause on the first piece, then on the last one */
    ctx->pause_at = ctx->pause_at ? T3309_LEN : T3309_LEN - len;
    return CURL_WRITEFUNC_PAUSE;
  }
  if((len > T3309_LEN - ctx->taken) ||
     memcmp(ptr, ctx->body + ctx->taken, len))
    return CURL_WRITEFUNC_ERROR;
  ctx->taken += len;
  return len;
}

static CURLcode t3309_setup(CURL **easy)
{
  CURLcode result = CURLE_OK;

  global_init(CURL_GLOBAL_ALL);
  *easy = curl_easy_init();
  if(!*easy) {
    curl_global_cleanup();
    return CURLE_OUT_OF_MEMORY;
  }
  return result;
}

static void t3309_stop(CURL *easy)
{
  curl_easy_cleanup(easy);
  curl_global_cleanup();
}

static CURLcode test_unit3309(const char *arg)
{
  CURL *easy = NULL;
  struct Curl_easy *data;
  struct connectdata conn;
  struct t3309_ctx ctx;
  CURLcode result;
  char *body;
  size_t i;
  int rounds;

  UNITTEST_BEGIN(t3309_setup(&easy))

  data = easy;
  memset(&conn, 0, sizeof(conn));
  conn.scheme = &Curl_scheme_http;
  data->conn = &conn;
  data->req.maxdownload = -1;

  memset(&ctx, 0, sizeof(ctx));
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, t3309_write_cb);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &ctx);

  body = curlx_malloc(T3309_LEN);
  result = body ? CURLE_OK : CURLE_OUT_OF_MEMORY;
  if(body) {
    /* every piece passed to the callback starts differently */
    for(i = 0; i < T3309_LEN; i++)
      body[i] = (char)((i + (i / CURL_MAX_WRITE_SIZE)) & 0x7f);
    ctx.body = body;
  }

  for(rounds = 0; !result && (rounds < T3309_ROUNDS); rounds++) {
    int unpaused;
    ctx.taken = ctx.pause_at = 0;
    result = Curl_client_write(data, CLIENTWRITE_BODY, body, T3309_LEN);
    for(unpaused = 0; !result && (unpaused < 2); unpaused++) {
      result = curl_easy_pause(easy, CURLPAUSE_CONT);
      if(!result)
        result = Curl_client_flush(data, FALSE);
    }
    if(!result)
      fail_unless(ctx.taken == T3309_LEN, "all data should be delivered");
  }
  fail_unless(!result, "every piece should be delivered once, in order");

  Curl_client_cleanup(data);
  data->conn = NULL;
  curlx_free(body);

  UNITTEST_END(t3309_stop(easy))
}
