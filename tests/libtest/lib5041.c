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
 * Reusing an easy handle after curl_easy_reset() must not send a Range
 * header left over from an earlier request when the new request has no
 * CURLOPT_RANGE, and must send only the custom Range header when one is set.
 */
static char outhdr[4096];

static int t5041_debug(CURL *curl, curl_infotype type, char *data,
                       size_t size, void *userp)
{
  (void)curl;
  (void)userp;
  if(type == CURLINFO_HEADER_OUT) {
    size_t len = strlen(outhdr);
    if(len + size < sizeof(outhdr)) {
      memcpy(outhdr + len, data, size);
      outhdr[len + size] = 0;
    }
  }
  return 0;
}

static CURLcode test_lib5041(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  struct curl_slist *list = NULL;

  start_test_timing();
  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_RANGE, "5-");
  easy_setopt(curl, CURLOPT_DEBUGFUNCTION, t5041_debug);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;
  curl_easy_reset(curl);

  /* second request: a Range header with no value suppresses the generated
     one, and no stale Range may be sent */
  outhdr[0] = 0;
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_RANGE, "0-");
  list = curl_slist_append(NULL, "Range:");
  easy_setopt(curl, CURLOPT_HTTPHEADER, list);
  easy_setopt(curl, CURLOPT_DEBUGFUNCTION, t5041_debug);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;
  if(strstr(outhdr, "Range:")) {
    curl_mprintf("stale Range header in second request:\n%s\n", outhdr);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }
  curl_easy_reset(curl);

  /* third request: custom Range header only */
  outhdr[0] = 0;
  curl_slist_free_all(list);
  list = curl_slist_append(NULL, "Range: bytes=2-3");
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_RANGE, "0-");
  easy_setopt(curl, CURLOPT_HTTPHEADER, list);
  easy_setopt(curl, CURLOPT_DEBUGFUNCTION, t5041_debug);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;
  if(strstr(outhdr, "Range: bytes=5-") ||
     !strstr(outhdr, "Range: bytes=2-3")) {
    curl_mprintf("unexpected Range headers in third request:\n%s\n", outhdr);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

test_cleanup:
  curl_slist_free_all(list);
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  return result;
}
