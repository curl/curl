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

/* The write callback accepts the first chunk and pauses via curl_easy_pause(),
   then the multi loop unpauses it. Protocols that deliver data before
   MSTATE_PERFORMING (such as FILE or IMAP LIST) must not end the transfer and
   drop buffered data while paused. */

struct t3452_ctx {
  CURL *easy;
  size_t total;
  int paused;
  int pauses;
};

static size_t t3452_write_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  struct t3452_ctx *ctx = (struct t3452_ctx *)userp;
  size_t len = size * nmemb;
  size_t i;

  if(ctx->paused) {
    curl_mfprintf(stderr, "write callback invoked while paused\n");
    return CURL_WRITEFUNC_ERROR;
  }

  for(i = 0; i < len; i++) {
    if(ptr[i] != 'A') {
      curl_mfprintf(stderr, "unexpected byte 0x%02x at offset %zu\n",
                    (unsigned char)ptr[i], ctx->total + i);
      return CURL_WRITEFUNC_ERROR;
    }
  }

  ctx->total += len;
  if(!ctx->pauses++) {
    ctx->paused = 1;
    curl_mfprintf(stderr, "write callback, call curl_easy_pause\n");
    if(curl_easy_pause(ctx->easy, CURLPAUSE_RECV))
      return CURL_WRITEFUNC_ERROR;
  }
  return len;
}

static CURLcode test_lib3452(const char *URL)
{
  CURL *curl = NULL;
  CURLM *multi = NULL;
  CURLMsg *msg;
  CURLcode result = CURLE_OK;
  struct t3452_ctx ctx;
  int running = 1;
  int msgs_left = 0;

  memset(&ctx, 0, sizeof(ctx));

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);
  multi_init(multi);

  ctx.easy = curl;
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t3452_write_cb);
  easy_setopt(curl, CURLOPT_WRITEDATA, &ctx);
  easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  multi_add_handle(multi, curl);

  while(running) {
    multi_perform(multi, &running);
    if(ctx.paused) {
      ctx.paused = 0;
      if(running) {
        curl_mfprintf(stderr, "perform loop, call curl_easy_unpause\n");
        result = curl_easy_pause(curl, CURLPAUSE_CONT);
        if(result) {
          curl_mfprintf(stderr, "curl_easy_pause(CONT) failed: %d\n",
                        (int)result);
          goto test_cleanup;
        }
      }
    }
    if(running) {
      CURLMcode mres = curl_multi_poll(multi, NULL, 0, 50, NULL);
      if(mres) {
        curl_mfprintf(stderr, "curl_multi_poll failed: %d\n", (int)mres);
        result = TEST_ERR_MULTI;
        goto test_cleanup;
      }
    }
  }

  msg = curl_multi_info_read(multi, &msgs_left);
  if(!msg || msg->msg != CURLMSG_DONE) {
    curl_mfprintf(stderr, "no CURLMSG_DONE\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }

  result = msg->data.result;
  curl_mprintf("result %d, %zu bytes\n", (int)result, ctx.total);

test_cleanup:
  if(multi && curl)
    curl_multi_remove_handle(multi, curl);
  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_global_cleanup();

  return result;
}
