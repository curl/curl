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

static CURLcode t1993_request(CURL *curl, const char *base_url, int part,
                              long timecond, curl_off_t timeval,
                              const char *label)
{
  char url[256];
  long unmet = -1;
  CURLcode result;

  curl_msnprintf(url, sizeof(url), "%s%04d", base_url, part);
  easy_setopt(curl, CURLOPT_URL, url);
  easy_setopt(curl, CURLOPT_TIMECONDITION, timecond);
  easy_setopt(curl, CURLOPT_TIMEVALUE_LARGE, timeval);

  result = curl_easy_perform(curl);
  if(result)
    return result;

  result = curl_easy_getinfo(curl, CURLINFO_CONDITION_UNMET, &unmet);
  if(result)
    return result;

  curl_mprintf("%s: rc=%d unmet=%ld\n", label, (int)result, unmet);

test_cleanup:
  return result;
}

static CURLcode test_lib1993(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  char url[256];

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  easy_setopt(curl, CURLOPT_WRITEFUNCTION, tutil_throwaway_cb);

  /* Beyond year 2038 (32-bit signed int): Sun, 06 Nov 2044 08:49:37 GMT.
     Response Last-Modified is in 2013 -> condition unmet. */
  result = t1993_request(curl, URL, 1, CURL_TIMECOND_IFMODSINCE,
                         (curl_off_t)2362034977LL, "ifmod-2044-unmet");
  if(result)
    goto test_cleanup;

  /* 1 second earlier than response Last-Modified (2044) -> condition met. */
  result = t1993_request(curl, URL, 2, CURL_TIMECOND_IFMODSINCE,
                         (curl_off_t)2362034976LL, "ifmod-2044-met");
  if(result)
    goto test_cleanup;

  /* If-Unmodified-Since with newer document -> condition unmet. */
  result = t1993_request(curl, URL, 2, CURL_TIMECOND_IFUNMODSINCE,
                         (curl_off_t)2362034976LL, "ifunmod-2044-unmet");
  if(result)
    goto test_cleanup;

  /* Last-Modified header with post-2038 value. */
  result = t1993_request(curl, URL, 3, CURL_TIMECOND_LASTMOD,
                         (curl_off_t)2362034977LL, "lastmod-2044");
  if(result)
    goto test_cleanup;

#ifndef _WIN32
  /* Windows gmtime_s() caps at year 3000. On systems with wider gmtime(),
     verify years around and beyond INT_MAX (2147483647) where tm_year + 1900
     would overflow a 32-bit signed int. */

  /* Tue, 31 Dec 2147483647 23:59:59 GMT (year == INT_MAX) */
  result = t1993_request(curl, URL, 3, CURL_TIMECOND_IFMODSINCE,
                         (curl_off_t)67767976233532799LL, "year-int-max");
  if(result)
    goto test_cleanup;

  /* Wed, 01 Jan 2147483648 00:00:00 GMT (year == INT_MAX + 1) */
  result = t1993_request(curl, URL, 3, CURL_TIMECOND_IFMODSINCE,
                         (curl_off_t)67767976233532800LL, "year-over-int-max");
  if(result)
    goto test_cleanup;

  /* Wed, 31 Dec 2147485547 23:59:59 GMT (tm_year == INT_MAX) */
  result = t1993_request(curl, URL, 3, CURL_TIMECOND_IFUNMODSINCE,
                         (curl_off_t)67768036191676799LL, "year-tm-max");
  if(result)
    goto test_cleanup;
#endif

  /* Out-of-range value (tm_year == INT_MAX + 1, year 2147485548):
     curlx_gmtime() rejects it with CURLE_BAD_FUNCTION_ARGUMENT. */
  curl_msnprintf(url, sizeof(url), "%s%04d", URL, 3);
  easy_setopt(curl, CURLOPT_URL, url);
  easy_setopt(curl, CURLOPT_TIMECONDITION, CURL_TIMECOND_IFMODSINCE);
  easy_setopt(curl, CURLOPT_TIMEVALUE_LARGE, (curl_off_t)67768036191676800LL);
  result = curl_easy_perform(curl);
  if(result != CURLE_BAD_FUNCTION_ARGUMENT) {
    curl_mfprintf(stderr, "overflow timevalue returned %d\n", (int)result);
    if(!result)
      result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }
  curl_mprintf("overflow: rc=%d\n", (int)result);
  result = CURLE_OK;

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
