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
 * Duplicate a parsed URL handle using curl_url_dup and modify the copy.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

int main(void)
{
  CURLU *url = curl_url();
  if(url) {
    CURLUcode uc = curl_url_set(url, CURLUPART_URL,
                                "https://example.com/api/v1", 0);
    if(!uc) {
      /* Clone the URL handle and adjust the path on the duplicate */
      CURLU *copy = curl_url_dup(url);
      if(copy) {
        char *orig_str = NULL;
        char *copy_str = NULL;

        curl_url_set(copy, CURLUPART_PATH, "/api/v2/status", 0);

        if(!curl_url_get(url, CURLUPART_URL, &orig_str, 0)) {
          printf("Original: %s\n", orig_str);
          curl_free(orig_str);
        }
        if(!curl_url_get(copy, CURLUPART_URL, &copy_str, 0)) {
          printf("Duplicate: %s\n", copy_str);
          curl_free(copy_str);
        }

        curl_url_cleanup(copy);
      }
    }
    curl_url_cleanup(url);
  }

  return 0;
}
