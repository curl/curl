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

struct t1995_ctx {
  int paused;
};

static bool t1995_contains(const char *hay, size_t hlen, const char *needle)
{
  size_t nlen = strlen(needle);
  size_t i;
  if(nlen > hlen)
    return FALSE;
  for(i = 0; i <= hlen - nlen; i++) {
    if(!memcmp(hay + i, needle, nlen))
      return TRUE;
  }
  return FALSE;
}

static int t1995_debug_cb(CURL *handle, curl_infotype type, char *data,
                          size_t size, void *userp)
{
  struct t1995_ctx *ctx = userp;
  if(type == CURLINFO_TEXT && t1995_contains(data, size, "shuts down")) {
    CURLcode rc = curl_easy_pause(handle, CURLPAUSE_RECV);
    ctx->paused++;
    curl_mprintf("pause: rc=%d\n", (int)rc);
  }
  return 0;
}

static CURLcode test_lib1995(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  struct t1995_ctx ctx = { 0 };
  const char req[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
  char buf[512];
  size_t n = 0;
  int i;

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_CONNECT_ONLY, 1L);
  easy_setopt(curl, CURLOPT_HTTP_VERSION,
              (long)CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  easy_setopt(curl, CURLOPT_DEBUGFUNCTION, t1995_debug_cb);
  easy_setopt(curl, CURLOPT_DEBUGDATA, &ctx);

  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  result = curl_easy_send(curl, req, sizeof(req) - 1, &n);
  if(result)
    goto test_cleanup;

  for(i = 0; i < 40; i++) {
    result = curl_easy_recv(curl, buf, sizeof(buf), &n);
    if(result != CURLE_AGAIN)
      break;
    curlx_wait_ms(50);
  }

  curl_mprintf("paused=%d\n", ctx.paused);
  if(ctx.paused != 1) {
    curl_mfprintf(stderr, "expected debug callback pause once, got %d\n",
                  ctx.paused);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }
  result = CURLE_OK;

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  return result;
}
