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
 * Retrieve proxy usage, CONNECT status code, proxy error, and proxy TLS
 * verification result using curl_easy_getinfo.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    long used_proxy = 0;
    long connect_code = 0;
    long proxy_error = 0;
    long proxy_ssl_verify = 0;

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
    curl_easy_setopt(curl, CURLOPT_PROXY, "https://proxy.example.com:8443");

    result = curl_easy_perform(curl);

    curl_easy_getinfo(curl, CURLINFO_USED_PROXY, &used_proxy);
    curl_easy_getinfo(curl, CURLINFO_HTTP_CONNECTCODE, &connect_code);
    curl_easy_getinfo(curl, CURLINFO_PROXY_ERROR, &proxy_error);
    curl_easy_getinfo(curl, CURLINFO_PROXY_SSL_VERIFYRESULT,
                      &proxy_ssl_verify);

    printf("Used proxy:       %ld\n", used_proxy);
    printf("CONNECT code:     %ld\n", connect_code);
    printf("Proxy error:      %ld\n", proxy_error);
    printf("Proxy SSL verify: %ld\n", proxy_ssl_verify);

    if(result != CURLE_OK)
      fprintf(stderr, "curl_easy_perform() failed: %s\n",
              curl_easy_strerror(result));

    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return (int)result;
}
