/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | | |_) | |
 *                            | (__| |_| |  _ {| |___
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
 * This software is distributed on an "AS IS" basis, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied.
 *
 * SPDX-License-Identifier: curl
 *
 ***************************************************************************/
#include "first.h"

struct t1734_state {
  bool saw_search_header;
  bool body_before_header;
  size_t body_len;
};

static size_t t1734_header_cb(char *ptr, size_t size, size_t nmemb,
                              void *userp)
{
  struct t1734_state *st = (struct t1734_state *)userp;
  size_t len = size * nmemb;

  if((len >= 9) && !strncmp(ptr, "* SEARCH ", 9))
    st->saw_search_header = TRUE;

  return len;
}

static size_t t1734_write_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  struct t1734_state *st = (struct t1734_state *)userp;
  size_t len = size * nmemb;
  (void)ptr;

  if(len && !st->saw_search_header)
    /* body data arrived before the SEARCH line was passed to the header
       callback */
    st->body_before_header = TRUE;

  st->body_len += len;
  return len;
}

static CURLcode test_lib1734(const char *URL)
{
  CURL *curl = NULL;
  CURLcode code;
  CURLcode result = CURLE_OK;
  struct t1734_state st;

  memset(&st, 0, sizeof(st));

  global_init(CURL_GLOBAL_ALL);

  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_HEADERFUNCTION, t1734_header_cb);
  easy_setopt(curl, CURLOPT_HEADERDATA, &st);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t1734_write_cb);
  easy_setopt(curl, CURLOPT_WRITEDATA, &st);

  code = curl_easy_perform(curl);
  if(code != CURLE_OK) {
    curl_mfprintf(stderr, "%s:%d curl_easy_perform() failed, "
                  "with code %d (%s)\n",
                  __FILE__, __LINE__, (int)code, curl_easy_strerror(code));
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }

  if(st.body_before_header) {
    curl_mfprintf(stderr, "SEARCH body delivered before its header\n");
    result = TEST_ERR_MAJOR_BAD;
  }
  else if(!st.saw_search_header) {
    curl_mfprintf(stderr, "SEARCH response not passed to header callback\n");
    result = TEST_ERR_MAJOR_BAD;
  }
  else if(st.body_len < 900) {
    curl_mfprintf(stderr, "SEARCH body truncated: %zu bytes\n", st.body_len);
    result = TEST_ERR_MAJOR_BAD;
  }

test_cleanup:

  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
