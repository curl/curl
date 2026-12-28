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
 * Retrieve transfer timing metrics in seconds using curl_easy_getinfo.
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

    result = curl_easy_perform(curl);
    if(result == CURLE_OK) {
      double namelookup = 0.0;
      double connect = 0.0;
      double appconnect = 0.0;
      double pretransfer = 0.0;
      double starttransfer = 0.0;
      double redirect = 0.0;
      double total = 0.0;

      curl_easy_getinfo(curl, CURLINFO_NAMELOOKUP_TIME, &namelookup);
      curl_easy_getinfo(curl, CURLINFO_CONNECT_TIME, &connect);
      curl_easy_getinfo(curl, CURLINFO_APPCONNECT_TIME, &appconnect);
      curl_easy_getinfo(curl, CURLINFO_PRETRANSFER_TIME, &pretransfer);
      curl_easy_getinfo(curl, CURLINFO_STARTTRANSFER_TIME, &starttransfer);
      curl_easy_getinfo(curl, CURLINFO_REDIRECT_TIME, &redirect);
      curl_easy_getinfo(curl, CURLINFO_TOTAL_TIME, &total);

      printf("Name lookup:    %.6f s\n", namelookup);
      printf("Connect:        %.6f s\n", connect);
      printf("App connect:    %.6f s\n", appconnect);
      printf("Pre-transfer:   %.6f s\n", pretransfer);
      printf("Start transfer: %.6f s\n", starttransfer);
      printf("Redirect:       %.6f s\n", redirect);
      printf("Total:          %.6f s\n", total);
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
