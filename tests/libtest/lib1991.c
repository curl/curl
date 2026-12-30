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

static CURLcode test_lib1991(const char *URL)
{
  CURL *curl = NULL;
  CURLSH *share = NULL;
  CURLcode result = CURLE_OK;

  global_init(CURL_GLOBAL_ALL);

  share = curl_share_init();
  if(!share) {
    curl_mfprintf(stderr, "curl_share_init() failed\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  if(curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE)) {
    curl_mfprintf(stderr, "curl_share_setopt() failed\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }

  easy_init(curl);

  /* the cookie engine is on and stores the received cookie in the share */
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_COOKIEFILE, "");
  easy_setopt(curl, CURLOPT_SHARE, share);
  result = curl_easy_perform(curl);
  if(result) {
    curl_mfprintf(stderr, "retrieve 1 failed\n");
    goto test_cleanup;
  }

  /* disable the cookie engine. Setting the share (again) afterwards must not
     enable it: no cookie is sent in the second request */
  easy_setopt(curl, CURLOPT_COOKIEFILE, NULL);
  easy_setopt(curl, CURLOPT_SHARE, share);
  result = curl_easy_perform(curl);
  if(result)
    curl_mfprintf(stderr, "retrieve 2 failed\n");

test_cleanup:
  curl_easy_cleanup(curl);
  curl_share_cleanup(share);
  curl_global_cleanup();
  return result;
}
