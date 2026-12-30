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

/* Pause the first transfer on each host so its connection stays busy. */
static size_t t3236_write_cb(char *buf, size_t size, size_t nmemb,
                             void *userp)
{
  bool *paused = userp;
  (void)buf;
  (void)size;
  (void)nmemb;
  *paused = TRUE;
  return CURL_WRITEFUNC_PAUSE;
}

static CURLcode t3236_wait(CURLM *multi, const bool *flag, int want_pending)
{
  CURLcode result = CURLE_OK;

  for(;;) {
    CURLMsg *msg;
    curl_off_t pending = -1;
    int running, left, numfds;

    multi_perform(multi, &running);
    msg = curl_multi_info_read(multi, &left);
    while(msg) {
      if(msg->msg == CURLMSG_DONE) {
        result = msg->data.result ? msg->data.result : TEST_ERR_FAILURE;
        goto test_cleanup;
      }
      msg = curl_multi_info_read(multi, &left);
    }
    if(flag && *flag)
      break;
    if(want_pending >= 0 &&
       !curl_multi_get_offt(multi, CURLMINFO_XFERS_PENDING, &pending) &&
       pending == want_pending)
      break;
    if(!running) {
      result = TEST_ERR_FAILURE;
      break;
    }
    multi_poll(multi, NULL, 0, 50, &numfds);
    abort_on_test_timeout();
  }

test_cleanup:
  return result;
}

static CURLcode test_lib3236(const char *URL)
{
  CURLM *multi = NULL;
  CURL *easy[4] = { NULL };
  struct curl_slist *resolve = NULL;
  struct curl_slist *list;
  bool paused[2] = { FALSE, FALSE };
  char entry[256];
  char url[2][256];
  CURLcode result = CURLE_OK;
  int i;

  (void)URL;
  start_test_timing();
  global_init(CURL_GLOBAL_ALL);

  curl_msnprintf(entry, sizeof(entry), "one.example.curl:%s:%s",
                 libtest_arg3, libtest_arg2);
  list = curl_slist_append(resolve, entry);
  if(!list) {
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  resolve = list;

  curl_msnprintf(entry, sizeof(entry), "two.example.curl:%s:%s",
                 libtest_arg3, libtest_arg2);
  list = curl_slist_append(resolve, entry);
  if(!list) {
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  resolve = list;

  curl_msnprintf(url[0], sizeof(url[0]), "http://one.example.curl:%s/%d",
                 libtest_arg3, testnum);
  curl_msnprintf(url[1], sizeof(url[1]), "http://two.example.curl:%s/%d",
                 libtest_arg3, testnum);

  multi_init(multi);
  multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, 1L);

  /* Queue two pending transfers on host one between two busy transfers on
   * different hosts, then clean up the multi handle directly. */
  for(i = 0; i < 4; i++) {
    easy_init(easy[i]);
    easy_setopt(easy[i], CURLOPT_URL, url[i == 3 ? 1 : 0]);
    easy_setopt(easy[i], CURLOPT_RESOLVE, resolve);
    easy_setopt(easy[i], CURLOPT_VERBOSE, 1L);
    if(i == 0 || i == 3) {
      easy_setopt(easy[i], CURLOPT_WRITEFUNCTION, t3236_write_cb);
      easy_setopt(easy[i], CURLOPT_WRITEDATA, &paused[i == 3 ? 1 : 0]);
    }
  }

  multi_add_handle(multi, easy[0]);
  result = t3236_wait(multi, &paused[0], -1);
  if(result)
    goto test_cleanup;

  multi_add_handle(multi, easy[1]);
  multi_add_handle(multi, easy[2]);
  result = t3236_wait(multi, NULL, 2);
  if(result)
    goto test_cleanup;

  multi_add_handle(multi, easy[3]);
  result = t3236_wait(multi, &paused[1], -1);
  if(result)
    goto test_cleanup;

  curl_multi_cleanup(multi);
  multi = NULL;

test_cleanup:
  if(multi) {
    for(i = 0; i < 4; i++)
      curl_multi_remove_handle(multi, easy[i]);
    curl_multi_cleanup(multi);
  }
  for(i = 0; i < 4; i++)
    curl_easy_cleanup(easy[i]);
  curl_slist_free_all(resolve);
  curl_global_cleanup();
  return result;
}
