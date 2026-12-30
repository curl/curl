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
 * Retrieve available and used HTTP and proxy authentication bitmasks using
 * curl_easy_getinfo.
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
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/protected");
    curl_easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_ANY);
    curl_easy_setopt(curl, CURLOPT_USERPWD, "user:secret");

    result = curl_easy_perform(curl);
    if(result == CURLE_OK) {
      long http_avail = 0;
      long http_used = 0;
      long proxy_avail = 0;
      long proxy_used = 0;

      curl_easy_getinfo(curl, CURLINFO_HTTPAUTH_AVAIL, &http_avail);
      curl_easy_getinfo(curl, CURLINFO_HTTPAUTH_USED, &http_used);
      curl_easy_getinfo(curl, CURLINFO_PROXYAUTH_AVAIL, &proxy_avail);
      curl_easy_getinfo(curl, CURLINFO_PROXYAUTH_USED, &proxy_used);

      printf("HTTP auth available:  0x%lx (used: 0x%lx)\n",
             (unsigned long)http_avail, (unsigned long)http_used);
      printf("Proxy auth available: 0x%lx (used: 0x%lx)\n",
             (unsigned long)proxy_avail, (unsigned long)proxy_used);
    }
    else {
      fprintf(stderr, "curl_easy_perform() failed: %s\n",
              curl_easy_strerror(result));
    }

    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return (int)result;
}
