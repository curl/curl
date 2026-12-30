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
 * argv1 = URL on the first host
 * argv2 = URL on the second host
 * argv3 = port
 * argv4 = address
 */

static CURLcode test_lib1988(const char *URL)
{
  CURLcode result = CURLE_OK;
  CURL *curl = NULL;
  struct curl_slist *hosts = NULL;
  struct curl_slist *tmp;
  char host[128];

  if(test_argc < 5)
    return TEST_ERR_MAJOR_BAD;

  res_global_init(CURL_GLOBAL_ALL);
  if(result)
    return result;

  /* both host names lead to the same test server */
  curl_msnprintf(host, sizeof(host), "firsthost:%s:%s",
                 libtest_arg3, libtest_arg4);
  hosts = curl_slist_append(NULL, host);
  if(!hosts) {
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  curl_msnprintf(host, sizeof(host), "secondhost:%s:%s",
                 libtest_arg3, libtest_arg4);
  tmp = curl_slist_append(hosts, host);
  if(!tmp) {
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  hosts = tmp;

  easy_init(curl);

  easy_setopt(curl, CURLOPT_RESOLVE, hosts);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, tutil_throwaway_cb);
  easy_setopt(curl, CURLOPT_HTTPAUTH, (long)CURLAUTH_DIGEST);

  /* log in at the first host, which leaves its challenge in the handle */
  easy_setopt(curl, CURLOPT_USERPWD, "alice:secret");
  easy_setopt(curl, CURLOPT_URL, URL);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* the second host sends its own challenge to a request without
     credentials */
  easy_setopt(curl, CURLOPT_USERPWD, NULL);
  easy_setopt(curl, CURLOPT_URL, libtest_arg2);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* with the credentials back, the second host must get the response to
     its own challenge, not to the one of the first host */
  easy_setopt(curl, CURLOPT_USERPWD, "alice:secret");
  result = curl_easy_perform(curl);

test_cleanup:

  curl_easy_cleanup(curl);
  curl_slist_free_all(hosts);
  curl_global_cleanup();
  return result;
}
