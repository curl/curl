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

#ifndef CURL_DISABLE_WEBSOCKETS
static size_t t2727_read_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  (void)ptr;
  (void)size;
  (void)nmemb;
  (void)userp;
  /* nothing to send for now */
  return CURL_READFUNC_PAUSE;
}

/* Slow down after having provided the data, to send the 21 bytes of the frame
 * in three steps with a second in between. EOF is read at the second step. */
static size_t t2728_read_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  static const char data[] = "getting it done";
  static bool sent = FALSE;
  (void)size;
  if(sent)
    return 0;
  if((nmemb < CURL_CSTRLEN(data)) ||
     curl_easy_setopt(userp, CURLOPT_MAX_SEND_SPEED_LARGE, (curl_off_t)10))
    return CURL_READFUNC_ABORT;
  sent = TRUE;
  memcpy(ptr, data, CURL_CSTRLEN(data));
  return CURL_CSTRLEN(data);
}

static size_t t2727_write_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  CURL *curl = userp;
  const struct curl_ws_frame *meta = curl_ws_meta(curl);
  (void)size;
  if(meta && (meta->flags & CURLWS_TEXT))
    curl_mprintf("text %.*s\n", (int)nmemb, ptr);
  else if(meta && (meta->flags & CURLWS_CLOSE))
    curl_mprintf("close\n");
  else
    return CURL_WRITEFUNC_ERROR;
  return nmemb;
}
#endif

static CURLcode test_lib2727(const char *URL)
{
#ifndef CURL_DISABLE_WEBSOCKETS
  CURL *curl;
  CURLcode result = CURLE_OK;

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_USERAGENT, "client/test2727");
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)TEST_HANG_TIMEOUT);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t2727_write_cb);
  easy_setopt(curl, CURLOPT_WRITEDATA, curl);
  easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  if(testnum == 2728) {
    easy_setopt(curl, CURLOPT_READFUNCTION, t2728_read_cb);
    easy_setopt(curl, CURLOPT_READDATA, curl);
    easy_setopt(curl, CURLOPT_MAX_SEND_SPEED_LARGE, (curl_off_t)1000);
  }
  else
    easy_setopt(curl, CURLOPT_READFUNCTION, t2727_read_cb);

  result = curl_easy_perform(curl);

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
