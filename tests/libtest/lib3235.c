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

struct t3235_lock_ctx {
  int depth;
};

static void t3235_lock(CURL *handle, curl_lock_data data,
                       curl_lock_access laccess, void *useptr)
{
  struct t3235_lock_ctx *ctx = useptr;
  (void)handle;
  (void)data;
  (void)laccess;
  ctx->depth++;
}

static void t3235_unlock(CURL *handle, curl_lock_data data, void *useptr)
{
  struct t3235_lock_ctx *ctx = useptr;
  (void)handle;
  (void)data;
  ctx->depth--;
}

static CURLcode test_lib3235(const char *URL)
{
  CURLSH *share = NULL;
  CURL *easy = NULL;
  CURLSHcode shresult;
  CURLcode result = CURLE_OK;
  struct t3235_lock_ctx lock_ctx = { 0 };
  int i;

  global_init(CURL_GLOBAL_ALL);

  share = curl_share_init();
  if(!share) {
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  shresult = curl_share_setopt(share, CURLSHOPT_USERDATA, &lock_ctx);
  if(shresult != CURLSHE_OK) {
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }
  shresult = curl_share_setopt(share, CURLSHOPT_LOCKFUNC, t3235_lock);
  if(shresult != CURLSHE_OK) {
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }
  shresult = curl_share_setopt(share, CURLSHOPT_UNLOCKFUNC, t3235_unlock);
  if(shresult != CURLSHE_OK) {
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  /* Run two share -> connect -> unshare cycles to verify that unsharing
     destroys the shared connection pool and re-sharing reinitializes it. */
  for(i = 0; i < 2; i++) {
    shresult = curl_share_setopt(share, CURLSHOPT_SHARE,
                                 CURL_LOCK_DATA_CONNECT);
    if(shresult != CURLSHE_OK) {
      result = TEST_ERR_FAILURE;
      goto test_cleanup;
    }

    easy_init(easy);
    easy_setopt(easy, CURLOPT_URL, URL);
    easy_setopt(easy, CURLOPT_CONNECT_ONLY, 1L);
    easy_setopt(easy, CURLOPT_SHARE, share);
    result = curl_easy_perform(easy);
    curl_easy_cleanup(easy);
    easy = NULL;
    if(result != CURLE_OK)
      goto test_cleanup;

    shresult = curl_share_setopt(share, CURLSHOPT_UNSHARE,
                                 CURL_LOCK_DATA_CONNECT);
    if(shresult != CURLSHE_OK) {
      result = TEST_ERR_FAILURE;
      goto test_cleanup;
    }
  }

  if(lock_ctx.depth) {
    curl_mfprintf(stderr, "unbalanced share lock depth: %d\n", lock_ctx.depth);
    result = TEST_ERR_FAILURE;
  }

test_cleanup:
  curl_easy_cleanup(easy);
  curl_share_cleanup(share);
  curl_global_cleanup();
  return result;
}
