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

static size_t t1928_discard(char *ptr, size_t size, size_t nmemb, void *userp)
{
  (void)ptr;
  (void)userp;
  return size * nmemb;
}

static CURLcode test_lib1928(const char *URL)
{
  CURLcode result = CURLE_OK;
  CURLSHcode sresult = CURLSHE_OK;
  CURLSH *share = NULL;
  CURL *curl = NULL;
  FILE *fp;
  int i;

  /* Write a line exceeding MAX_HSTS_LINE so detaching the share fails. */
  fp = curlx_fopen(libtest_arg2, "wb");
  if(!fp)
    return TEST_ERR_FAILURE;
  for(i = 0; i < 5000; i++)
    fputc('a', fp);
  fputc('\n', fp);
  curlx_fclose(fp);

  global_init(CURL_GLOBAL_ALL);

  share = curl_share_init();
  if(!share) {
    result = CURLE_OUT_OF_MEMORY;
    goto test_cleanup;
  }
  sresult = curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_HSTS);
  if(sresult) {
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  easy_init(curl);
  easy_setopt(curl, CURLOPT_SHARE, share);
  easy_setopt(curl, CURLOPT_HSTS, libtest_arg2);

  result = curl_easy_setopt(curl, CURLOPT_SHARE, NULL);
  if(result != CURLE_TOO_LARGE) {
    curl_mfprintf(stderr, "CURLOPT_SHARE=NULL returned %d, expected %d\n",
                  (int)result, (int)CURLE_TOO_LARGE);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t1928_discard);
  result = curl_easy_perform(curl);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_share_cleanup(share);
  curl_global_cleanup();
  return result;
}
