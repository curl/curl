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
 * Retrieve HTTP transfer metadata (scheme, method, version, sizes, redirects,
 * Retry-After, and remote filetime) using curl_easy_getinfo.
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
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_FILETIME, 1L);

    result = curl_easy_perform(curl);
    if(result == CURLE_OK) {
      char *scheme = NULL;
      char *method = NULL;
      long http_version = 0;
      long header_size = 0;
      long request_size = 0;
      long redirect_count = 0;
      curl_off_t retry_after = 0;
      curl_off_t filetime = -1;

      curl_easy_getinfo(curl, CURLINFO_SCHEME, &scheme);
      curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_METHOD, &method);
      curl_easy_getinfo(curl, CURLINFO_HTTP_VERSION, &http_version);
      curl_easy_getinfo(curl, CURLINFO_HEADER_SIZE, &header_size);
      curl_easy_getinfo(curl, CURLINFO_REQUEST_SIZE, &request_size);
      curl_easy_getinfo(curl, CURLINFO_REDIRECT_COUNT, &redirect_count);
      curl_easy_getinfo(curl, CURLINFO_RETRY_AFTER, &retry_after);
      curl_easy_getinfo(curl, CURLINFO_FILETIME_T, &filetime);

      printf("Scheme:         %s\n", scheme ? scheme : "");
      printf("Method:         %s\n", method ? method : "");
      printf("HTTP version:   %ld\n", http_version);
      printf("Request size:   %ld bytes\n", request_size);
      printf("Header size:    %ld bytes\n", header_size);
      printf("Redirects:      %ld\n", redirect_count);
      printf("Retry-After:    %" CURL_FORMAT_CURL_OFF_T " s\n", retry_after);
      printf("Remote time:    %" CURL_FORMAT_CURL_OFF_T "\n", filetime);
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
