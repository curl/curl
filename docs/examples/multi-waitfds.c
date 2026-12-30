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
 * Extract multi handle file descriptors with curl_multi_waitfds and signal
 * wakeup with curl_multi_wakeup.
 * </DESC>
 */
#include <stdio.h>
#include <stdlib.h>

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
    struct curl_waitfd ufds[16];
    unsigned int fd_count = 0;
    int still_running = 1;
    CURLMcode mresult;

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
    curl_multi_add_handle(multi, curl);

    mresult = curl_multi_perform(multi, &still_running);
    if(mresult == CURLM_OK) {
      /* Query the descriptors currently waited on by the multi handle */
      mresult = curl_multi_waitfds(multi, ufds, 16, &fd_count);
      if(mresult == CURLM_OK)
        printf("Multi handle has %u active wait fd(s)\n", fd_count);

      /* Wake up any sleeping curl_multi_poll() call on this multi handle */
      curl_multi_wakeup(multi);
      curl_multi_poll(multi, NULL, 0, 1000, NULL);
    }

    curl_multi_remove_handle(multi, curl);
  }

  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return 0;
}
