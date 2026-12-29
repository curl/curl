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
 * Signal a network change to clear cached connections and DNS entries on a
 * multi handle using CURLMOPT_NETWORK_CHANGED.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

static void run_multi(CURLM *multi)
{
  int still_running = 1;

  while(still_running) {
    CURLMcode mresult = curl_multi_perform(multi, &still_running);
    if(mresult != CURLM_OK) {
      fprintf(stderr, "curl_multi_perform() failed: %s\n",
              curl_multi_strerror(mresult));
      break;
    }

    if(still_running) {
      mresult = curl_multi_poll(multi, NULL, 0, 1000, NULL);
      if(mresult != CURLM_OK) {
        fprintf(stderr, "curl_multi_poll() failed: %s\n",
                curl_multi_strerror(mresult));
        break;
      }
    }
  }
}

int main(void)
{
  CURLM *multi;
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  multi = curl_multi_init();
  curl = curl_easy_init();
  if(multi && curl) {
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");

    /* First transfer populates the multi handle's DNS and connection caches */
    curl_multi_add_handle(multi, curl);
    run_multi(multi);
    curl_multi_remove_handle(multi, curl);

    /* Notify libcurl that the network changed so idle connections and DNS
       cache entries are cleared before the next transfer */
    curl_multi_setopt(multi, CURLMOPT_NETWORK_CHANGED,
                      CURLMNWC_CLEAR_CONNS | CURLMNWC_CLEAR_DNS);

    curl_multi_add_handle(multi, curl);
    run_multi(multi);
    curl_multi_remove_handle(multi, curl);
  }

  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return 0;
}
