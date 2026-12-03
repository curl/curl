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

/* CURLOPT_FRESH_CONNECT only applies to the first request: the second
   request of an HTTP authentication round trip reuses the connection */
static CURLcode test_lib1995(const char *URL)
{
  CURL *curl;
  CURLcode result = CURLE_OK;
  long connects = 0;

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_USERPWD, "testuser:testpass");
  easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_DIGEST);
  easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, tutil_throwaway_cb);

  result = curl_easy_perform(curl);
  curl_easy_getinfo(curl, CURLINFO_NUM_CONNECTS, &connects);
  curl_mprintf("result %d\nconnects %ld\n", (int)result, connects);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  return result;
}
