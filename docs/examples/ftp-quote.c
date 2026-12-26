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
 * Send custom FTP commands before the transfer using CURLOPT_QUOTE and
 * CURLOPT_PREQUOTE.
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
    struct curl_slist *quote = curl_slist_append(NULL, "NOOP");
    struct curl_slist *prequote = curl_slist_append(NULL, "PWD");

    if(quote && prequote) {
      curl_easy_setopt(curl, CURLOPT_URL,
                       "ftp://ftp.example.com/pub/file.txt");

      /* Run commands before the FTP transfer starts */
      curl_easy_setopt(curl, CURLOPT_QUOTE, quote);

      /* Run commands after transfer type is set, immediately before the data
         transfer */
      curl_easy_setopt(curl, CURLOPT_PREQUOTE, prequote);

      result = curl_easy_perform(curl);
      if(result != CURLE_OK)
        fprintf(stderr, "curl_easy_perform() failed: %s\n",
                curl_easy_strerror(result));
    }

    curl_slist_free_all(quote);
    curl_slist_free_all(prequote);
    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return (int)result;
}
