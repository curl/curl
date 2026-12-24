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

static CURLcode test_lib1931(const char *URL)
{
  CURLcode result = CURLE_OK;
  CURL *curl = NULL;

  global_init(CURL_GLOBAL_ALL);

  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_COOKIEFILE, libtest_arg2);
  easy_setopt(curl, CURLOPT_COOKIESESSION, 1L);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* the first transfer skipped the session cookie, this one must read it */
  easy_setopt(curl, CURLOPT_COOKIESESSION, 0L);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* cookies cleared from the jar are read again from the file */
  easy_setopt(curl, CURLOPT_COOKIELIST, "ALL");
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  easy_setopt(curl, CURLOPT_COOKIELIST, "SESS");
  result = curl_easy_perform(curl);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
