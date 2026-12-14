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

/* CURLOPT_HTTPSIG_EXPIRES, CURLOPT_HTTPSIG_NONCE and CURLOPT_HTTPSIG_TAG:
   set them for one request, then switch them off again for the next */
static CURLcode test_lib5047(const char *URL)
{
  CURL *curl;
  CURLcode result = TEST_ERR_MAJOR_BAD;
  struct curl_slist *connect_to = NULL;

  if(curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) {
    curl_mfprintf(stderr, "curl_global_init() failed\n");
    return TEST_ERR_MAJOR_BAD;
  }

  curl = curl_easy_init();
  if(!curl) {
    curl_mfprintf(stderr, "curl_easy_init() failed\n");
    curl_global_cleanup();
    return TEST_ERR_MAJOR_BAD;
  }

  /* a negative lifetime is refused */
  result = curl_easy_setopt(curl, CURLOPT_HTTPSIG_EXPIRES, -1L);
  if(result != CURLE_BAD_FUNCTION_ARGUMENT) {
    curl_mfprintf(stderr, "CURLOPT_HTTPSIG_EXPIRES -1 returned %d\n",
                  (int)result);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  easy_setopt(curl, CURLOPT_HTTPSIG_ALGORITHM, CURLHTTPSIG_ED25519);
  easy_setopt(curl, CURLOPT_HTTPSIG_KEY,
              "9f8362f87a484a954e6e740c5b4c0e84"
              "229139a20aa8ab56ff66586f6a7d29c5");
  easy_setopt(curl, CURLOPT_HTTPSIG_KEYID, "test-key-ed25519");
  /* larger than the maximum, so one day is used */
  easy_setopt(curl, CURLOPT_HTTPSIG_EXPIRES, 86401L);
  easy_setopt(curl, CURLOPT_HTTPSIG_NONCE, 1L);
  easy_setopt(curl, CURLOPT_HTTPSIG_TAG, "replaced");
  easy_setopt(curl, CURLOPT_HTTPSIG_TAG, "web-bot-auth");
  easy_setopt(curl, CURLOPT_URL, URL);
  if(libtest_arg2) {
    connect_to = curl_slist_append(NULL, libtest_arg2);
    if(!connect_to)
      goto test_cleanup;
  }
  easy_setopt(curl, CURLOPT_CONNECT_TO, connect_to);

  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  easy_setopt(curl, CURLOPT_HTTPSIG_EXPIRES, 0L);
  easy_setopt(curl, CURLOPT_HTTPSIG_NONCE, 0L);
  easy_setopt(curl, CURLOPT_HTTPSIG_TAG, NULL);

  result = curl_easy_perform(curl);

test_cleanup:

  curl_slist_free_all(connect_to);
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
