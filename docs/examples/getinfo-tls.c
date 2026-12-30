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
 * Retrieve TLS verification result, default CA paths, early data sent,
 * TLS session pointer, and crypto engines using curl_easy_getinfo.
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
    char *cainfo = NULL;
    char *capath = NULL;
    struct curl_slist *engines = NULL;

    /* Query default built-in CA paths and available SSL engines */
    curl_easy_getinfo(curl, CURLINFO_CAINFO, &cainfo);
    curl_easy_getinfo(curl, CURLINFO_CAPATH, &capath);
    printf("Default CAINFO: %s\n", cainfo ? cainfo : "(none)");
    printf("Default CAPATH: %s\n", capath ? capath : "(none)");

    if(curl_easy_getinfo(curl, CURLINFO_SSL_ENGINES, &engines) == CURLE_OK &&
       engines) {
      struct curl_slist *e;
      for(e = engines; e; e = e->next)
        printf("SSL engine: %s\n", e->data);
      curl_slist_free_all(engines);
    }

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");

    result = curl_easy_perform(curl);
    if(result == CURLE_OK) {
      long verify_result = 0;
      curl_off_t earlydata = 0;
      struct curl_tlssessioninfo *tls_info = NULL;

      curl_easy_getinfo(curl, CURLINFO_SSL_VERIFYRESULT, &verify_result);
      curl_easy_getinfo(curl, CURLINFO_EARLYDATA_SENT_T, &earlydata);
      curl_easy_getinfo(curl, CURLINFO_TLS_SSL_PTR, &tls_info);

      printf("SSL verify result: %ld\n", verify_result);
      printf("Early data sent:   %" CURL_FORMAT_CURL_OFF_T " bytes\n",
             earlydata);
      if(tls_info)
        printf("TLS backend ID:    %d\n", (int)tls_info->backend);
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
