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
 * Retrieve microsecond transfer timing metrics using curl_easy_getinfo.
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
      curl_off_t queue_us = 0;
      curl_off_t appconnect_us = 0;
      curl_off_t pretransfer_us = 0;
      curl_off_t posttransfer_us = 0;
      curl_off_t starttransfer_us = 0;
      curl_off_t redirect_us = 0;

      curl_easy_getinfo(curl, CURLINFO_QUEUE_TIME_T, &queue_us);
      curl_easy_getinfo(curl, CURLINFO_APPCONNECT_TIME_T, &appconnect_us);
      curl_easy_getinfo(curl, CURLINFO_PRETRANSFER_TIME_T, &pretransfer_us);
      curl_easy_getinfo(curl, CURLINFO_POSTTRANSFER_TIME_T, &posttransfer_us);
      curl_easy_getinfo(curl, CURLINFO_STARTTRANSFER_TIME_T,
                        &starttransfer_us);
      curl_easy_getinfo(curl, CURLINFO_REDIRECT_TIME_T, &redirect_us);

      printf("Queue:          %" CURL_FORMAT_CURL_OFF_T " us\n", queue_us);
      printf("App connect:    %" CURL_FORMAT_CURL_OFF_T " us\n",
             appconnect_us);
      printf("Pre-transfer:   %" CURL_FORMAT_CURL_OFF_T " us\n",
             pretransfer_us);
      printf("Post-transfer:  %" CURL_FORMAT_CURL_OFF_T " us\n",
             posttransfer_us);
      printf("Start transfer: %" CURL_FORMAT_CURL_OFF_T " us\n",
             starttransfer_us);
      printf("Redirect:       %" CURL_FORMAT_CURL_OFF_T " us\n", redirect_us);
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
