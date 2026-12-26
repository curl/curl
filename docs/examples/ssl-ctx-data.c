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
/* <DESC>
 * Pass custom data to the SSL context callback using CURLOPT_SSL_CTX_DATA.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

struct sslctx_info {
  const char *label;
};

static CURLcode sslctx_cb(CURL *curl, void *sslctx, void *parm)
{
  const struct sslctx_info *info = (const struct sslctx_info *)parm;
  (void)curl;
  (void)sslctx;

  printf("SSL context callback invoked for %s\n", info->label);
  return CURLE_OK;
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    struct sslctx_info info = { "example.com" };

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");

    /* Set SSL context callback and custom data pointer */
    curl_easy_setopt(curl, CURLOPT_SSL_CTX_FUNCTION, sslctx_cb);
    curl_easy_setopt(curl, CURLOPT_SSL_CTX_DATA, &info);

    result = curl_easy_perform(curl);
    if(result != CURLE_OK)
      fprintf(stderr, "curl_easy_perform() failed: %s\n",
              curl_easy_strerror(result));

    /* always cleanup */
    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return (int)result;
}
