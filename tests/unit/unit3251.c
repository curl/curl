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

struct t3251_cb {
  bool fail_timer;  /* the next timer callback fails */
  bool fail_socket; /* the next socket callback fails */
  bool failed;
  curl_socket_t sock; /* the last one to watch */
};

static int t3251_timer(CURLM *multi, long ms, void *userp)
{
  struct t3251_cb *cb = userp;
  (void)multi;
  (void)ms;
  if(!cb->fail_timer)
    return 0;
  cb->fail_timer = FALSE;
  cb->failed = TRUE;
  return -1;
}

static int t3251_socket(CURL *easy, curl_socket_t s, int what, void *userp,
                        void *socketp)
{
  struct t3251_cb *cb = userp;
  (void)easy;
  (void)socketp;
  if(what != CURL_POLL_REMOVE)
    cb->sock = s;
  if(!cb->fail_socket)
    return 0;
  cb->fail_socket = FALSE;
  cb->failed = TRUE;
  return -1;
}

/* A callback fails when a waiter was woken for the released connection. All
 * transfers of the multi handle then fail. The waiter has to end, once, and
 * libcurl has to return. */
static CURLcode test_unit3251(const char *arg)
{
  struct Curl_multi *multi = NULL;
  struct Curl_easy *e[2] = { NULL };
  int round;
  size_t i;
  CURLcode result;

  global_init(CURL_GLOBAL_ALL);
  for(round = 0; round < 4; round++) {
    struct t3251_cb cb = { FALSE, FALSE, FALSE, CURL_SOCKET_BAD };
    bool action = (round & 1) != 0;
    int running, left, calls, done = 0;

    multi = curl_multi_init();
    abort_unless(multi &&
                 !curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS,
                                    1L) &&
                 !curl_multi_setopt(multi, CURLMOPT_TIMERDATA, &cb) &&
                 !curl_multi_setopt(multi, CURLMOPT_TIMERFUNCTION,
                                    t3251_timer) &&
                 !curl_multi_setopt(multi, CURLMOPT_SOCKETDATA, &cb) &&
                 !curl_multi_setopt(multi, CURLMOPT_SOCKETFUNCTION,
                                    t3251_socket), "create multi");
    for(i = 0; i < CURL_ARRAYSIZE(e); i++) {
      e[i] = curl_easy_init();
      abort_unless(e[i] && !curl_easy_setopt(e[i], CURLOPT_URL, arg) &&
                   !curl_easy_setopt(e[i], CURLOPT_TIMEOUT, 30L), "options");
    }
    /* The server never replies. Use the event API, so that the socket is
     * known to the application when its transfer is removed. */
    abort_unless(!curl_multi_add_handle(multi, e[0]), "add holder");
    do {
      abort_unless(!curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0,
                                             &running) && running, "timer");
      if(cb.sock != CURL_SOCKET_BAD)
        abort_unless(!curl_multi_socket_action(multi, cb.sock, 0, &running) &&
                     running, "socket");
      if(e[0]->mstate != MSTATE_PERFORMING)
        abort_unless(!curl_multi_poll(multi, NULL, 0, 10, NULL), "poll");
    } while(e[0]->mstate != MSTATE_PERFORMING);
    abort_unless(!curl_multi_add_handle(multi, e[1]) &&
                 !curl_multi_perform(multi, &running) &&
                 e[1]->mstate == MSTATE_PENDING, "wait");

    if(round < 2)
      cb.fail_timer = TRUE;
    else
      cb.fail_socket = TRUE;
    /* These return an error when the callback fails. */
    (void)curl_multi_remove_handle(multi, e[0]);
    for(calls = 0; calls < 5; calls++) {
      CURLMsg *msg;
      if(action)
        (void)curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0,
                                       &running);
      else
        (void)curl_multi_perform(multi, &running);
      for(msg = curl_multi_info_read(multi, &left); msg;
          msg = curl_multi_info_read(multi, &left)) {
        fail_unless(msg->easy_handle == e[1] &&
                    msg->data.result == CURLE_ABORTED_BY_CALLBACK,
                    "waiter ends with the callback error");
        done++;
      }
    }
    fail_unless(cb.failed, "callback was not called");
    fail_unless(done == 1, "waiter was not reported once");

    curl_multi_cleanup(multi);
    multi = NULL;
    for(i = 0; i < CURL_ARRAYSIZE(e); i++) {
      curl_easy_cleanup(e[i]);
      e[i] = NULL;
    }
  }

unit_test_abort:
  if(multi)
    curl_multi_cleanup(multi);
  for(i = 0; i < CURL_ARRAYSIZE(e); i++)
    curl_easy_cleanup(e[i]);
  curl_global_cleanup();
  return (CURLcode)unitfail;
}
