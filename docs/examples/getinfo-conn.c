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
 * Retrieve connection endpoints, IDs, connection count, and OS errno using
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
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");

    result = curl_easy_perform(curl);
    if(result == CURLE_OK) {
      char *primary_ip = NULL;
      char *local_ip = NULL;
      long primary_port = 0;
      long local_port = 0;
      long num_connects = 0;
      curl_off_t conn_id = -1;
      curl_off_t xfer_id = -1;

      curl_easy_getinfo(curl, CURLINFO_PRIMARY_IP, &primary_ip);
      curl_easy_getinfo(curl, CURLINFO_PRIMARY_PORT, &primary_port);
      curl_easy_getinfo(curl, CURLINFO_LOCAL_IP, &local_ip);
      curl_easy_getinfo(curl, CURLINFO_LOCAL_PORT, &local_port);
      curl_easy_getinfo(curl, CURLINFO_NUM_CONNECTS, &num_connects);
      curl_easy_getinfo(curl, CURLINFO_CONN_ID, &conn_id);
      curl_easy_getinfo(curl, CURLINFO_XFER_ID, &xfer_id);

      printf("Remote: %s:%ld\n", primary_ip ? primary_ip : "", primary_port);
      printf("Local:  %s:%ld\n", local_ip ? local_ip : "", local_port);
      printf("Connections created: %ld\n", num_connects);
      printf("Connection ID: %" CURL_FORMAT_CURL_OFF_T "\n", conn_id);
      printf("Transfer ID:   %" CURL_FORMAT_CURL_OFF_T "\n", xfer_id);
    }
    else {
      long os_err = 0;
      curl_easy_getinfo(curl, CURLINFO_OS_ERRNO, &os_err);
      fprintf(stderr, "curl_easy_perform() failed: %s (OS errno %ld)\n",
              curl_easy_strerror(result), os_err);
    }

    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return (int)result;
}
