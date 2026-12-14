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

/*
 * The authentication method picked for one host must not be used for
 * another host when the handle is reused. The other host is asked first.
 *
 * URL1, URL2, CURLOPT_RESOLVE entry for URL2
 */
static CURLcode test_lib1754(const char *URL)
{
  CURLcode result;
  CURL *curl;
  struct curl_slist *resolve = NULL;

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

  resolve = curl_slist_append(resolve, libtest_arg3);

  easy_setopt(curl, CURLOPT_WRITEFUNCTION, tutil_throwaway_cb);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  easy_setopt(curl, CURLOPT_RESOLVE, resolve);
  easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_ANY);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_USERPWD, "iam:myself");
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  easy_setopt(curl, CURLOPT_URL, libtest_arg2);
  easy_setopt(curl, CURLOPT_USERPWD, "you:yours");
  result = curl_easy_perform(curl);

test_cleanup:

  curl_slist_free_all(resolve);
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
