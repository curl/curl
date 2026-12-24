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

/* The write callback pauses on its first two calls and the progress callback
   unpauses. The second pause is on the data delivered again after the first
   unpause, when the whole response has already arrived. */

struct t3451_status {
  CURL *curl;
  int calls;
  int halted;
};

static int t3451_xferinfo(void *userp, curl_off_t dltotal, curl_off_t dlnow,
                          curl_off_t ultotal, curl_off_t ulnow)
{
  struct t3451_status *st = (struct t3451_status *)userp;
  (void)dltotal;
  (void)dlnow;
  (void)ultotal;
  (void)ulnow;
  if(st->halted) {
    st->halted = 0;
    curl_easy_pause(st->curl, CURLPAUSE_CONT);
  }
  return 0;
}

static size_t t3451_write_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  struct t3451_status *st = (struct t3451_status *)userp;
  if(++st->calls <= 2) {
    st->halted = 1;
    return CURL_WRITEFUNC_PAUSE;
  }
  return fwrite(ptr, size, nmemb, stdout);
}

static CURLcode test_lib3451(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  struct t3451_status st;

  memset(&st, 0, sizeof(st));

  global_init(CURL_GLOBAL_ALL);

  easy_init(curl);
  st.curl = curl;

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t3451_write_cb);
  easy_setopt(curl, CURLOPT_WRITEDATA, &st);
  easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, t3451_xferinfo);
  easy_setopt(curl, CURLOPT_XFERINFODATA, &st);
  easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  result = curl_easy_perform(curl);

test_cleanup:

  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
