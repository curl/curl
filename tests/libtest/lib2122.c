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
#include "first.h"

struct t2122_ctx {
  CURL *curl;
  char held[128]; /* start of the data refused by pausing */
  size_t held_len;
  int pauses; /* times left to refuse that data */
  int state; /* 0: not paused yet, 1: paused, 2: unpaused, 3: delivered */
  bool in_write; /* test 2125 is inside the write callback */
};

static size_t t2122_write(char *ptr, size_t size, size_t nmemb, void *userp)
{
  struct t2122_ctx *ctx = userp;
  size_t len = size * nmemb;

  if(ctx->in_write) {
    curl_mfprintf(stderr, "write callback called recursively\n");
    return CURL_WRITEFUNC_ERROR;
  }

  switch(ctx->state) {
  case 0:
    ctx->held_len = len;
    memcpy(ctx->held, ptr, CURLMIN(len, sizeof(ctx->held)));
    break;
  case 1:
    curl_mfprintf(stderr, "write callback called while paused\n");
    return CURL_WRITEFUNC_ERROR;
  case 2:
    /* the refused data must come back first and on its own, not held
       back until more data arrives from the server */
    if((len != ctx->held_len) ||
       memcmp(ptr, ctx->held, CURLMIN(len, sizeof(ctx->held)))) {
      curl_mfprintf(stderr, "got %zu bytes after unpause, "
                    "expected the %zu refused ones\n", len, ctx->held_len);
      return CURL_WRITEFUNC_ERROR;
    }
    if(testnum == 2125) {
      /* pausing and unpausing in here must not deliver the held data
         again from within this callback */
      CURLcode result;
      ctx->in_write = TRUE;
      result = curl_easy_pause(ctx->curl, CURLPAUSE_RECV);
      if(!result)
        result = curl_easy_pause(ctx->curl, CURLPAUSE_CONT);
      ctx->in_write = FALSE;
      if(result)
        return CURL_WRITEFUNC_ERROR;
    }
    break;
  default:
    break;
  }
  if(ctx->pauses) {
    /* refuse the data, it has to come back after the unpause */
    ctx->pauses--;
    ctx->state = 1;
    return CURL_WRITEFUNC_PAUSE;
  }
  ctx->state = 3;
  fwrite(ptr, size, nmemb, stdout);
  return len;
}

static int t2122_xferinfo(void *userp, curl_off_t dltotal, curl_off_t dlnow,
                          curl_off_t ultotal, curl_off_t ulnow)
{
  struct t2122_ctx *ctx = userp;
  (void)dltotal;
  (void)dlnow;
  (void)ultotal;
  (void)ulnow;
  if(ctx->state == 1) {
    CURLcode result;
    ctx->state = 2;
    result = curl_easy_pause(ctx->curl, CURLPAUSE_CONT);
    if(result)
      return 1;
    if(ctx->state == 2) {
      curl_mfprintf(stderr, "refused data not delivered on unpause\n");
      return 1;
    }
  }
  return 0;
}

static CURLcode test_lib2122(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  struct t2122_ctx ctx;

  memset(&ctx, 0, sizeof(ctx));
  /* test 2124 refuses the same data a second time */
  ctx.pauses = (testnum == 2124) ? 2 : 1;
  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);
  ctx.curl = curl;
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t2122_write);
  easy_setopt(curl, CURLOPT_WRITEDATA, &ctx);
  easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, t2122_xferinfo);
  easy_setopt(curl, CURLOPT_XFERINFODATA, &ctx);
  easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
  /* fail instead of hang, should the refused data never come back */
  easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)TEST_HANG_TIMEOUT);

  result = curl_easy_perform(curl);
  if(!result && (ctx.state != 3)) {
    curl_mfprintf(stderr, "transfer done, refused data not delivered\n");
    result = TEST_ERR_FAILURE;
  }

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  return result;
}
