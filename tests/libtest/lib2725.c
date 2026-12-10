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
#include "first.h"

/*
 * The server sends a run of PING frames before a TEXT frame. libcurl
 * answers them with automatic PONGs, but curl_ws_recv() must not keep
 * answering them for as long as they arrive: it returns CURLE_AGAIN on
 * the way, so the application gets control back.
 */
static CURLcode test_lib2725(const char *URL)
{
#ifndef CURL_DISABLE_WEBSOCKETS
  CURLcode result = CURLE_OK;
  CURL *curl;
  bool again = FALSE;

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_CONNECT_ONLY, 2L);

  result = curl_easy_perform(curl);
  if(result) {
    curl_mfprintf(stderr,
                  "%s:%d curl_easy_perform() failed with code %d (%s)\n",
                  __FILE__, __LINE__, (int)result, curl_easy_strerror(result));
    goto test_cleanup;
  }

  for(;;) {
    char buffer[64];
    size_t nread;
    const struct curl_ws_frame *meta;

    result = curl_ws_recv(curl, buffer, sizeof(buffer), &nread, &meta);
    if(result == CURLE_AGAIN) {
      again = TRUE;
      continue;
    }
    if(result) {
      curl_mfprintf(stderr, "%s:%d curl_ws_recv() failed with code %d (%s)\n",
                    __FILE__, __LINE__, (int)result,
                    curl_easy_strerror(result));
      break;
    }
    if(meta->flags & CURLWS_TEXT) {
      curl_mfprintf(stdout, "text: %.*s\n", (int)nread, buffer);
      curl_mfprintf(stdout, "CURLE_AGAIN before the text: %s\n",
                    again ? "yes" : "no");
    }
    else if(meta->flags & CURLWS_CLOSE) {
      curl_mfprintf(stdout, "close\n");
      break;
    }
  }

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  return result;
#else
  (void)URL;
  curl_mfprintf(stderr, "Missing support\n");
  return CURLE_UNSUPPORTED_PROTOCOL;
#endif
}
