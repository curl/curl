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
/*
 * This test uploads with CURLOPT_KEEP_SENDING_ON_ERROR and waits for a
 * 100-continue. The server redirects before the body is sent, so the body is
 * read after the redirect has been received and has to be rewound for the
 * next request.
 */

#include "first.h"

static const char t1600_data[] = "upload-that-is-sent-after-the-redirect";
static const size_t t1600_datalen = CURL_CSTRLEN(t1600_data);

static size_t t1600_read_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  size_t *pos = userp;
  size_t len = t1600_datalen - *pos;

  if(len > size * nmemb)
    len = size * nmemb;
  memcpy(ptr, t1600_data + *pos, len);
  *pos += len;
  return len;
}

static int t1600_seek_cb(void *userp, curl_off_t offset, int origin)
{
  size_t *pos = userp;

  if(origin != SEEK_SET || offset)
    return CURL_SEEKFUNC_FAIL;
  *pos = 0;
  return CURL_SEEKFUNC_OK;
}

static CURLcode test_lib1600(const char *URL)
{
  CURLcode result;
  CURL *curl;
  struct curl_slist *headers = NULL;
  size_t pos = 0;

  if(curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) {
    curl_mfprintf(stderr, "curl_global_init() failed\n");
    return TEST_ERR_MAJOR_BAD;
  }

  curl = curl_easy_init();
  if(!curl) {
    curl_mfprintf(stderr, "curl_easy_init() failed\n");
    curl_global_cleanup();
    return TEST_ERR_MAJOR_BAD;
  }

  headers = curl_slist_append(headers, "Expect: 100-continue");

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  easy_setopt(curl, CURLOPT_HEADER, 1L);
  easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  easy_setopt(curl, CURLOPT_INFILESIZE, (long)t1600_datalen);
  easy_setopt(curl, CURLOPT_READFUNCTION, t1600_read_cb);
  easy_setopt(curl, CURLOPT_READDATA, &pos);
  easy_setopt(curl, CURLOPT_SEEKFUNCTION, t1600_seek_cb);
  easy_setopt(curl, CURLOPT_SEEKDATA, &pos);
  easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  easy_setopt(curl, CURLOPT_EXPECT_100_TIMEOUT_MS, 99000L);
  easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
  easy_setopt(curl, CURLOPT_KEEP_SENDING_ON_ERROR, 1L);

  result = curl_easy_perform(curl);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  curl_slist_free_all(headers);

  return result;
}
