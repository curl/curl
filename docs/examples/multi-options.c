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
 * Configure concurrent multiplexed streams, resolver thread limit, and quick
 * exit behavior on a multi handle.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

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
    int still_running = 1;

    /* Allow up to 200 concurrent multiplexed HTTP/2 or HTTP/3 streams */
    curl_multi_setopt(multi, CURLMOPT_MAX_CONCURRENT_STREAMS, 200L);

    /* Cap the threaded DNS resolver pool to 5 threads */
    curl_multi_setopt(multi, CURLMOPT_RESOLVE_THREADS_MAX, 5L);

    /* Skip joining slow resolver threads on cleanup when exiting promptly */
    curl_multi_setopt(multi, CURLMOPT_QUICK_EXIT, 1L);

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
    curl_multi_add_handle(multi, curl);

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

    curl_multi_remove_handle(multi, curl);
  }

  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return 0;
}
