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
 * Query added handles and transfer counts on a multi handle using
 * curl_multi_get_handles, curl_multi_get_offt, and curl_multi_strerror.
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
    CURLMcode mresult;
    curl_off_t added = 0;
    CURL **list;

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");

    mresult = curl_multi_add_handle(multi, curl);
    if(mresult != CURLM_OK) {
      fprintf(stderr, "curl_multi_add_handle() failed: %s\n",
              curl_multi_strerror(mresult));
    }
    else {
      /* Query total number of handles added to the multi handle */
      if(curl_multi_get_offt(multi, CURLMINFO_XFERS_ADDED, &added) == CURLM_OK)
        printf("Transfers added: %" CURL_FORMAT_CURL_OFF_T "\n", added);

      /* Retrieve and iterate over all currently added easy handles */
      list = curl_multi_get_handles(multi);
      if(list) {
        int i;
        for(i = 0; list[i]; i++) {
          curl_multi_remove_handle(multi, list[i]);
          curl_easy_cleanup(list[i]);
        }
        curl_free(list);
        curl = NULL;
      }
      else
        curl_multi_remove_handle(multi, curl);
    }
  }

  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return 0;
}
