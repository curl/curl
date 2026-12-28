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
 * Query transfer counters on a multi handle using curl_multi_get_offt and
 * the CURLMINFO_* options.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

static void show_multi_info(CURLM *multi, const char *stage)
{
  curl_off_t added = 0;
  curl_off_t current = 0;
  curl_off_t running = 0;
  curl_off_t pending = 0;
  curl_off_t done = 0;

  curl_multi_get_offt(multi, CURLMINFO_XFERS_ADDED, &added);
  curl_multi_get_offt(multi, CURLMINFO_XFERS_CURRENT, &current);
  curl_multi_get_offt(multi, CURLMINFO_XFERS_RUNNING, &running);
  curl_multi_get_offt(multi, CURLMINFO_XFERS_PENDING, &pending);
  curl_multi_get_offt(multi, CURLMINFO_XFERS_DONE, &done);

  printf("%s: added=%" CURL_FORMAT_CURL_OFF_T
         " current=%" CURL_FORMAT_CURL_OFF_T
         " running=%" CURL_FORMAT_CURL_OFF_T
         " pending=%" CURL_FORMAT_CURL_OFF_T
         " done=%" CURL_FORMAT_CURL_OFF_T "\n",
         stage, added, current, running, pending, done);
}

int main(void)
{
  CURLM *multi;
  CURL *curl1;
  CURL *curl2;
  int alreadyshown = 0;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  multi = curl_multi_init();
  curl1 = curl_easy_init();
  curl2 = curl_easy_init();
  if(multi && curl1 && curl2) {
    int still_running = 1;

    /* Limit concurrent connections so the second transfer starts pending */
    curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, 1L);

    curl_easy_setopt(curl1, CURLOPT_URL, "https://example.com/");
    curl_easy_setopt(curl2, CURLOPT_URL, "https://example.org/");

    curl_multi_add_handle(multi, curl1);
    curl_multi_add_handle(multi, curl2);
    show_multi_info(multi, "After add");

    while(still_running) {
      CURLMcode mresult = curl_multi_perform(multi, &still_running);
      if(mresult != CURLM_OK) {
        fprintf(stderr, "curl_multi_perform() failed: %s\n",
                curl_multi_strerror(mresult));
        break;
      }

      if(!alreadyshown++)
        show_multi_info(multi, "During perform");
      if(still_running) {
        mresult = curl_multi_poll(multi, NULL, 0, 1000, NULL);
        if(mresult != CURLM_OK) {
          fprintf(stderr, "curl_multi_poll() failed: %s\n",
                  curl_multi_strerror(mresult));
          break;
        }
      }
    }

    show_multi_info(multi, "After perform");

    curl_multi_remove_handle(multi, curl1);
    curl_multi_remove_handle(multi, curl2);
    show_multi_info(multi, "After remove");
  }

  curl_easy_cleanup(curl1);
  curl_easy_cleanup(curl2);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return 0;
}
