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

static CURLcode t1994_write_netrc(const char *filename, const char *passwd)
{
  FILE *f = curlx_fopen(filename, FOPEN_WRITETEXT);
  if(!f)
    return TEST_ERR_MAJOR_BAD;
  curl_mfprintf(f, "default login user password %s\n", passwd);
  return curlx_fclose(f) ? TEST_ERR_MAJOR_BAD : CURLE_OK;
}

static CURLcode test_lib1994(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  /* a transfer that reads the netrc file and then fails before it gets a
     connection, as the scheme is not allowed */
  result = t1994_write_netrc(libtest_arg2, "old");
  if(result)
    goto test_cleanup;
  easy_setopt(curl, CURLOPT_NETRC, CURL_NETRC_REQUIRED);
  easy_setopt(curl, CURLOPT_NETRC_FILE, libtest_arg2);
  easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http");
  easy_setopt(curl, CURLOPT_URL, "ftp://localhost/");
  result = curl_easy_perform(curl);
  if(result != CURLE_UNSUPPORTED_PROTOCOL) {
    curl_mfprintf(stderr, "first transfer returned %d\n", (int)result);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  /* the file changed, the next transfer must use the new content */
  result = t1994_write_netrc(libtest_arg2, "new");
  if(result)
    goto test_cleanup;
  easy_setopt(curl, CURLOPT_URL, URL);
  result = curl_easy_perform(curl);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
