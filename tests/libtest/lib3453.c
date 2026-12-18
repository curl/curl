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

/* The write callback takes every WebSocket frame, including an empty one,
   then pauses with curl_easy_pause(); the multi loop unpauses. Expected:
   3 calls (empty text frame, "hi" text frame, CLOSE frame) and transfer
   completion. */

#ifndef CURL_DISABLE_WEBSOCKETS

struct t3453_ctx {
  CURL *easy;
  int calls;
  int paused;
};

static size_t t3453_write(char *ptr, size_t size, size_t nmemb, void *userdata)
{
  struct t3453_ctx *ctx = userdata;
  size_t len = size * nmemb;
  const struct curl_ws_frame *meta = curl_ws_meta(ctx->easy);

  (void)ptr;
  curl_mprintf("call %d: flags %x len %zu\n",
               ++ctx->calls, meta ? (unsigned)meta->flags : 0, len);
  ctx->paused = 1;
  if(curl_easy_pause(ctx->easy, CURLPAUSE_RECV))
    return CURL_WRITEFUNC_ERROR;
  return len;
}

#endif

static CURLcode test_lib3453(const char *URL)
{
#ifndef CURL_DISABLE_WEBSOCKETS
  CURL *curl = NULL;
  CURLM *multi = NULL;
  CURLMsg *msg;
  CURLcode result = CURLE_OK;
  CURLcode xfer_result = CURLE_OK;
  struct t3453_ctx ctx;
  int running = 1;
  int pending;
  int i;

  memset(&ctx, 0, sizeof(ctx));

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);
  multi_init(multi);
  ctx.easy = curl;

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t3453_write);
  easy_setopt(curl, CURLOPT_WRITEDATA, &ctx);
  easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  multi_add_handle(multi, curl);

  for(i = 0; running && i < 200 && ctx.calls < 20; i++) {
    multi_perform(multi, &running);
    if(running && ctx.paused) {
      ctx.paused = 0;
      result = curl_easy_pause(curl, CURLPAUSE_CONT);
      if(result)
        goto test_cleanup;
    }
    if(running) {
      CURLMcode mc = curl_multi_poll(multi, NULL, 0, 20, NULL);
      if(mc) {
        result = TEST_ERR_MAJOR_BAD;
        goto test_cleanup;
      }
    }
  }

  if(!running) {
    msg = curl_multi_info_read(multi, &pending);
    if(!msg || msg->msg != CURLMSG_DONE) {
      result = TEST_ERR_MAJOR_BAD;
      goto test_cleanup;
    }
    xfer_result = msg->data.result;
  }

  curl_mprintf("done: %d calls, running %d, result %d\n",
               ctx.calls, running, (int)xfer_result);

test_cleanup:
  if(multi && curl)
    curl_multi_remove_handle(multi, curl);
  curl_multi_cleanup(multi);
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  return result;
#else
  (void)URL;
  curl_mfprintf(stderr, "Missing support\n");
  return CURLE_UNSUPPORTED_PROTOCOL;
#endif
}
