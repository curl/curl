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
 * Retrieve upload and delivered download byte counts using curl_easy_getinfo.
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
    static const char body[] = "sample payload";

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/upload");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
                     (curl_off_t)(sizeof(body) - 1));
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");

    result = curl_easy_perform(curl);
    if(result == CURLE_OK) {
      curl_off_t cl_ul = 0;
      curl_off_t ul = 0;
      curl_off_t delivered = 0;

      curl_easy_getinfo(curl, CURLINFO_CONTENT_LENGTH_UPLOAD_T, &cl_ul);
      curl_easy_getinfo(curl, CURLINFO_SIZE_UPLOAD_T, &ul);
      curl_easy_getinfo(curl, CURLINFO_SIZE_DELIVERED, &delivered);

      printf("Expected upload: %" CURL_FORMAT_CURL_OFF_T " bytes\n", cl_ul);
      printf("Uploaded:        %" CURL_FORMAT_CURL_OFF_T " bytes\n", ul);
      printf("Delivered body:  %" CURL_FORMAT_CURL_OFF_T " bytes\n",
             delivered);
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
