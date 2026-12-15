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

/* Accept hosts that are not in the known hosts file and add them to it,
   refuse hosts listed there with another key. */
static int t3992_keycb(CURL *curl, const struct curl_khkey *knownkey,
                       const struct curl_khkey *foundkey,
                       enum curl_khmatch match, void *clientp)
{
  (void)curl;
  (void)knownkey;
  (void)foundkey;
  (void)clientp;
  switch(match) {
  case CURLKHMATCH_OK:
    curl_mprintf("CURLKHMATCH_OK\n");
    return CURLKHSTAT_FINE;
  case CURLKHMATCH_MISSING:
    curl_mprintf("CURLKHMATCH_MISSING\n");
    return CURLKHSTAT_FINE_ADD_TO_FILE;
  default:
    curl_mprintf("CURLKHMATCH_MISMATCH\n");
    return CURLKHSTAT_REJECT;
  }
}

static CURLcode test_lib3992(const char *URL)
{
  CURL *curl;
  CURLcode result = CURLE_OK;

  global_init(CURL_GLOBAL_ALL);

  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_SSH_KNOWNHOSTS, libtest_arg2);
  easy_setopt(curl, CURLOPT_SSH_KEYFUNCTION, t3992_keycb);
  easy_setopt(curl, CURLOPT_USERPWD, libtest_arg3);
  easy_setopt(curl, CURLOPT_SSH_PRIVATE_KEYFILE, libtest_arg4);
  easy_setopt(curl, CURLOPT_SSH_PUBLIC_KEYFILE, libtest_arg5);

  result = curl_easy_perform(curl);

test_cleanup:

  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
