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
 * URL-encode and decode a string using curl_easy_escape and
 * curl_easy_unescape.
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
    static const char input[] = "hello world & curl/libcurl!";
    char *encoded = curl_easy_escape(curl, input, 0);
    if(encoded) {
      int outlen = 0;
      char *decoded;

      printf("Encoded: %s\n", encoded);

      decoded = curl_easy_unescape(curl, encoded, 0, &outlen);
      if(decoded) {
        printf("Decoded (%d bytes): %s\n", outlen, decoded);
        curl_free(decoded);
      }
      curl_free(encoded);
    }

    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return 0;
}
