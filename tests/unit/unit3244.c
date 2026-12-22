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
#include "unitcheck.h"
#include "urldata.h"

static CURLcode test_unit3244(const char *arg)
{
  CURLM *multi, *second = NULL;
  struct Curl_easy *e[4] = { NULL };
  CURLSH *pool, *other, *dns;
  size_t i;
  int running;
  CURLcode result;

  global_init(CURL_GLOBAL_ALL);
  multi = curl_multi_init();
  pool = curl_share_init();
  other = curl_share_init();
  dns = curl_share_init();
  abort_unless(multi && pool && other && dns, "create handles");
  abort_unless(!curl_share_setopt(pool, CURLSHOPT_SHARE,
                                  CURL_LOCK_DATA_CONNECT) &&
               !curl_share_setopt(other, CURLSHOPT_SHARE,
                                  CURL_LOCK_DATA_CONNECT) &&
               !curl_share_setopt(dns, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS),
               "configure shares");
  abort_unless(!curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, 1L),
               "one connection per pool");

  for(i = 0; i < CURL_ARRAYSIZE(e); i++) {
    e[i] = curl_easy_init();
    abort_unless(e[i] && !curl_easy_setopt(e[i], CURLOPT_URL, arg) &&
                 !curl_easy_setopt(e[i], CURLOPT_CONNECT_ONLY, 1L) &&
                 !curl_easy_setopt(e[i], CURLOPT_TIMEOUT, 10L) &&
                 !curl_easy_setopt(e[i], CURLOPT_SHARE, i < 2 ? NULL : pool),
                 "configure transfer");
  }
  /* Finish both CONNECT_ONLY transfers before adding either waiter. */
  abort_unless(!curl_multi_add_handle(multi, e[0]) &&
               !curl_multi_add_handle(multi, e[2]), "add holders");
  do {
    abort_unless(!curl_multi_perform(multi, &running), "connect");
    if(running)
      abort_unless(!curl_multi_poll(multi, NULL, 0, 100, NULL), "poll");
  } while(running);
  abort_unless(!e[0]->done && !e[2]->done, "hold connections");
  abort_unless(!curl_multi_add_handle(multi, e[1]) &&
               !curl_multi_add_handle(multi, e[3]) &&
               !curl_multi_perform(multi, &running) &&
               e[1]->mstate == MSTATE_PENDING &&
               e[3]->mstate == MSTATE_PENDING, "one waiter per pool");

  fail_unless(!curl_easy_setopt(e[1], CURLOPT_SHARE, dns), "share DNS");
  fail_unless(curl_easy_setopt(e[1], CURLOPT_SHARE, pool) ==
              CURLE_BAD_FUNCTION_ARGUMENT && e[1]->share == dns,
              "join shared pool");
  fail_unless(!curl_easy_setopt(e[1], CURLOPT_SHARE, NULL), "unshare DNS");
  fail_unless(!curl_easy_setopt(e[3], CURLOPT_SHARE, pool), "same pool");
  fail_unless(curl_easy_setopt(e[3], CURLOPT_SHARE, other) ==
              CURLE_BAD_FUNCTION_ARGUMENT && e[3]->share == pool,
              "switch pools");
  fail_unless(curl_easy_setopt(e[3], CURLOPT_SHARE, NULL) ==
              CURLE_BAD_FUNCTION_ARGUMENT && e[3]->share == pool,
              "leave shared pool");

  /* A slot released in the shared pool serves that pool's waiter. The
   * waiter in the multi handle's own pool still has no capacity. */
  abort_unless(!curl_multi_remove_handle(multi, e[2]) &&
               !curl_multi_perform(multi, &running), "release shared slot");
  /* CONNECT_ONLY to a local server may already have completed. */
  fail_unless(e[3]->mstate > MSTATE_CONNECT && !e[3]->done,
              "shared pool waiter was not served");
  fail_unless(e[1]->mstate == MSTATE_PENDING, "wrong pool was served");

  abort_unless(!curl_multi_remove_handle(multi, e[3]), "close shared holder");
  curl_multi_cleanup(multi);
  fail_unless(!curl_easy_setopt(e[1], CURLOPT_SHARE, pool), "after cleanup");

  multi = curl_multi_init();
  second = curl_multi_init();
  abort_unless(multi && second, "create two multi handles");
  abort_unless(!curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, 1L),
               "one connection per pool");
  for(i = 0; i < 2; i++) {
    CURLM *m = i ? second : multi;
    struct Curl_easy *holder = e[2 * i];
    abort_unless(!curl_multi_add_handle(m, holder), "add holder");
    do {
      abort_unless(!curl_multi_perform(m, &running), "connect");
      if(running)
        abort_unless(!curl_multi_poll(m, NULL, 0, 100, NULL), "poll");
    } while(running);
    abort_unless(!holder->done, "hold connection");
  }
  abort_unless(!curl_multi_add_handle(multi, e[1]) &&
               !curl_multi_perform(multi, &running) &&
               e[1]->mstate == MSTATE_PENDING, "wait for shared slot");
  abort_unless(!curl_multi_remove_handle(second, e[2]) &&
               !curl_multi_perform(multi, &running) &&
               e[1]->mstate == MSTATE_PENDING, "release without local wake");
  /* Removing a local handle retries a waiter in the shared pool. */
  abort_unless(!curl_multi_remove_handle(multi, e[0]) &&
               !curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0,
                                         &running), "release local slot");
  fail_unless(e[1]->mstate > MSTATE_CONNECT && !e[1]->done,
              "shared pool waiter in the other multi was not served");

unit_test_abort:
  if(multi)
    curl_multi_cleanup(multi);
  if(second)
    curl_multi_cleanup(second);
  for(i = 0; i < CURL_ARRAYSIZE(e); i++)
    curl_easy_cleanup(e[i]);
  if(dns)
    curl_share_cleanup(dns);
  if(other)
    curl_share_cleanup(other);
  if(pool)
    curl_share_cleanup(pool);
  curl_global_cleanup();
  return (CURLcode)unitfail;
}
