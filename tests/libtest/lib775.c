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

static size_t t775_read_cb(char *ptr, size_t size, size_t nmemb, void *stream)
{
  size_t *left = stream;
  size_t amount = nmemb * size; /* Total bytes curl wants */

  if(amount > *left)
    amount = *left;
  memset(ptr, 'x', amount);
  *left -= amount;
  return amount;
}

static CURLcode test_lib775(const char *URL)
{
  CURLcode result = TEST_ERR_MAJOR_BAD;
  CURL *curl = NULL;
  curl_off_t port;
  size_t left = 1053700; /* large enough to invoke the 100-continue behavior */

  if(curlx_str_number(&libtest_arg2, &port, 0xffff))
    return result;

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_PORT, (long)port);
  easy_setopt(curl, CURLOPT_HEADER, 1L);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  if(testnum == 776) {
    /* makes the first request go without the body */
    easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_DIGEST);
    easy_setopt(curl, CURLOPT_USERPWD, "testuser:testpass");
    easy_setopt(curl, CURLOPT_POSTFIELDS, "test");
  }
  else {
    easy_setopt(curl, CURLOPT_UPLOAD, 1L);
    easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t)left);
    easy_setopt(curl, CURLOPT_READFUNCTION, t775_read_cb);
    easy_setopt(curl, CURLOPT_READDATA, &left);
    easy_setopt(curl, CURLOPT_EXPECT_100_TIMEOUT_MS, 99000L);
  }

  result = curl_easy_perform(curl);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
