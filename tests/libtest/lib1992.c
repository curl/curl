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

static void t1992_show_ct(const char *label, CURL *curl)
{
  char untouched[] = "untouched";
  char *ct = untouched;
  CURLcode result = curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &ct);
  if(ct)
    curl_mprintf("%s: rc=%d ct='%s'\n", label, (int)result, ct);
  else
    curl_mprintf("%s: rc=%d ct=(NULL)\n", label, (int)result);
}

static CURLcode t1992_fetch(CURL *curl, const char *base_url, int part,
                            const char *label)
{
  char url[256];
  CURLcode result;

  curl_msnprintf(url, sizeof(url), "%s%04d", base_url, part);
  easy_setopt(curl, CURLOPT_URL, url);
  result = curl_easy_perform(curl);
  if(result)
    return result;
  t1992_show_ct(label, curl);

test_cleanup:
  return result;
}

static CURLcode test_lib1992(const char *URL)
{
  CURL *curl = NULL;
  CURL *dupe = NULL;
  CURLcode result = CURLE_OK;

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  /* Fresh handle before any transfer: CURLE_OK with NULL */
  t1992_show_ct("init", curl);

  /* Invalid arguments: NULL handle and NULL output pointer */
  t1992_show_ct("null-handle", NULL);
  result = curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, (char **)NULL);
  curl_mprintf("null-arg: rc=%d\n", (int)result);
  result = CURLE_OK;

  easy_setopt(curl, CURLOPT_WRITEFUNCTION, tutil_throwaway_cb);

  /* Working: standard Content-Type header */
  result = t1992_fetch(curl, URL, 1, "basic");
  if(result)
    goto test_cleanup;

  /* Working: case-insensitive header name and trimmed whitespace */
  result = t1992_fetch(curl, URL, 2, "case-trim");
  if(result)
    goto test_cleanup;

  /* Working: multiple Content-Type headers (last non-empty wins,
     trailing empty header is ignored) */
  result = t1992_fetch(curl, URL, 3, "multi");
  if(result)
    goto test_cleanup;

  /* Not set on a duplicated handle, while original keeps its value */
  dupe = curl_easy_duphandle(curl);
  if(!dupe) {
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  t1992_show_ct("dupe", dupe);
  t1992_show_ct("orig-after-dupe", curl);

  /* Cleared by curl_easy_reset() */
  curl_easy_reset(curl);
  t1992_show_ct("reset", curl);

  easy_setopt(curl, CURLOPT_WRITEFUNCTION, tutil_throwaway_cb);

  /* Working: non-2xx (>= 200) HTTP response with Content-Type */
  result = t1992_fetch(curl, URL, 4, "http-404");
  if(result)
    goto test_cleanup;

  /* Not working: response without Content-Type clears previous value */
  result = t1992_fetch(curl, URL, 5, "missing");
  if(result)
    goto test_cleanup;

  /* Not working: empty / whitespace-only Content-Type header */
  result = t1992_fetch(curl, URL, 6, "empty");
  if(result)
    goto test_cleanup;

  /* Not working: Content-Type only in 1xx informational response is ignored */
  result = t1992_fetch(curl, URL, 7, "info-1xx");
  if(result)
    goto test_cleanup;

  /* Set a valid Content-Type, then fail a transfer on the reused handle */
  result = t1992_fetch(curl, URL, 1, "before-fail");
  if(result)
    goto test_cleanup;

  easy_setopt(curl, CURLOPT_URL, "http://[invalid/");
  result = curl_easy_perform(curl);
  if(result != CURLE_URL_MALFORMAT) {
    curl_mfprintf(stderr, "invalid URL transfer returned %d\n", (int)result);
    goto test_cleanup;
  }
  result = CURLE_OK;
  t1992_show_ct("after-fail", curl);

test_cleanup:
  curl_easy_cleanup(dupe);
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
