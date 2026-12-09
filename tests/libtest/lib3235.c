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

/* Pauses the transfer on the first call, when `*userp` is not set yet. */
static size_t t3235_write_cb(char *ptr, size_t size, size_t nmemb,
                             void *userp)
{
  int *paused = userp;
  (void)ptr;
  if(!*paused) {
    *paused = 1;
    return CURL_WRITEFUNC_PAUSE;
  }
  return size * nmemb;
}

static CURLcode test_lib3235(const char *URL)
{
  CURLSH *share = NULL;
  CURLM *multi = NULL;
  CURL *curl = NULL;  /* runs on the multi handle */
  CURL *other = NULL; /* another easy handle using the same share */
  struct CURLMsg *msg;
  int paused = 0;
  int no_pause = 1;
  int still_running = 1;
  int left = 0;
  CURLcode result = CURLE_OK;

  start_test_timing();

  global_init(CURL_GLOBAL_ALL);

  share = curl_share_init();
  if(!share) {
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }
  if(curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT)) {
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  multi_init(multi);

  easy_init(curl);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_SHARE, share);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t3235_write_cb);
  easy_setopt(curl, CURLOPT_WRITEDATA, &paused);
  multi_add_handle(multi, curl);

  /* Run the transfer until it pauses in the write callback. It keeps its
     connection. */
  while(!paused && still_running) {
    multi_perform(multi, &still_running);
    abort_on_test_timeout();
    if(!paused && still_running) {
      int num;
      multi_poll(multi, NULL, 0, 100, &num);
    }
  }
  if(!paused) {
    curl_mfprintf(stderr, "transfer ended without being paused\n");
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  /* A transfer with another easy handle. It gets a connection of its own in
     the pool of the share. */
  easy_init(other);
  easy_setopt(other, CURLOPT_URL, URL);
  easy_setopt(other, CURLOPT_SHARE, share);
  easy_setopt(other, CURLOPT_WRITEFUNCTION, t3235_write_cb);
  easy_setopt(other, CURLOPT_WRITEDATA, &no_pause);
  result = curl_easy_perform(other);
  if(result)
    goto test_cleanup;

  /* Upkeep on all connections of the pool that are due. It has to leave the
     connection of the paused transfer alone, the one of `other` is idle. */
  easy_setopt(other, CURLOPT_UPKEEP_INTERVAL_MS, 1L);
  curlx_wait_ms(20);
  result = curl_easy_upkeep(other);
  if(result) {
    curl_mfprintf(stderr, "curl_easy_upkeep() failed: %d\n", (int)result);
    goto test_cleanup;
  }

  /* the paused transfer completes */
  result = curl_easy_pause(curl, CURLPAUSE_CONT);
  if(result)
    goto test_cleanup;
  still_running = 1;
  while(still_running) {
    multi_perform(multi, &still_running);
    abort_on_test_timeout();
    if(still_running) {
      int num;
      multi_poll(multi, NULL, 0, 100, &num);
    }
  }
  msg = curl_multi_info_read(multi, &left);
  if(!msg || (msg->msg != CURLMSG_DONE)) {
    curl_mfprintf(stderr, "paused transfer did not complete\n");
    result = TEST_ERR_FAILURE;
  }
  else
    result = msg->data.result;

test_cleanup:
  curl_multi_remove_handle(multi, curl);
  curl_easy_cleanup(curl);
  curl_easy_cleanup(other);
  curl_multi_cleanup(multi);
  curl_share_cleanup(share);
  curl_global_cleanup();
  return result;
}
