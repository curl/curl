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
#include "multiif.h"

/* Like DoH cleanup, retire a different pending transfer during a run. */
static void t3237_done(struct Curl_easy *data, struct Curl_easy *other,
                       CURLcode result)
{
  fail_unless(result == CURLE_OPERATION_TIMEDOUT, "expected timeout");
  fail_unless(other->mstate == MSTATE_PENDING, "other waiter was woken");
  fail_unless(!Curl_multi_remove_handle(data->multi, other), "remove waiter");
}

static int t3237_timer(CURLM *multi, long ms, void *userp)
{
  long *timeout = userp;
  (void)multi;
  *timeout = ms;
  return 0;
}

/* Remember the transfer whose socket the event loop was last told about. */
static int t3237_socket(CURL *easy, curl_socket_t s, int what, void *userp,
                        void *socketp)
{
  CURL **polled = userp;
  (void)s;
  (void)socketp;
  if(what != CURL_POLL_REMOVE)
    *polled = easy;
  return 0;
}

static CURLcode test_unit3237(const char *arg)
{
  struct Curl_multi *multi;
  struct Curl_easy *e[7] = { NULL };
  bool keepalive = testnum == 3246;
  bool total = testnum == 3238 || keepalive;
  /* Hold one slot, queue A A A A B. Or hold A and B, queue A A A B B. */
  const char *order = total ? "AAAAAB" : "ABAAABB";
  size_t i, held = keepalive ? 0 : (total ? 1 : 2);
  int running, left;
  long timeout = -1;
  CURLcode result;

  global_init(CURL_GLOBAL_ALL);
  multi = curl_multi_init();
  abort_unless(multi, "create multi");
  abort_unless(!curl_multi_setopt(multi, total ?
                                  CURLMOPT_MAX_TOTAL_CONNECTIONS :
                                  CURLMOPT_MAX_HOST_CONNECTIONS, 1L),
               "set connection limit");
  for(i = 0; order[i]; i++) {
    const char *url = order[i] == 'A' ? arg : libtest_arg2;
    e[i] = curl_easy_init();
    abort_unless(e[i] && !curl_easy_setopt(e[i], CURLOPT_URL, url) &&
                 !curl_easy_setopt(e[i], CURLOPT_IPRESOLVE,
                                   CURL_IPRESOLVE_V4) &&
                 !curl_easy_setopt(e[i], CURLOPT_TIMEOUT, 30L), "options");
    if(i < held)
      abort_unless(!curl_easy_setopt(e[i], CURLOPT_CONNECT_ONLY, 1L), "hold");
    else if(keepalive)
      abort_unless(!curl_easy_setopt(e[i], CURLOPT_HTTP_VERSION,
                                     CURL_HTTP_VERSION_1_1), "HTTP/1.1");
    else if(total || i == 2)
      abort_unless(!curl_easy_setopt(e[i], CURLOPT_FRESH_CONNECT, 1L), "new");
    abort_unless(!curl_multi_add_handle(multi, e[i]), "add transfer");
    if(i < held && !(i == 1 && testnum == 3245)) {
      CURLMsg *msg;
      do {
        abort_unless(!curl_multi_perform(multi, &running), "connect");
        if(running)
          abort_unless(!curl_multi_poll(multi, NULL, 0, 100, NULL), "poll");
      } while(running);
      msg = curl_multi_info_read(multi, &left);
      abort_unless(msg && !msg->data.result, "hold connection");
    }
  }
  abort_unless(!curl_multi_perform(multi, &running), "queue waiters");
  abort_unless(Curl_uint32_bset_count(&multi->pending) == 5, "five waiters");

  if(keepalive) {
    /* A finishes, then its first waiter takes the idle connection.
     * The next release must go to B, ahead of the remaining A waiters. */
    for(i = 0; i < 3; i++) {
      CURLMsg *msg;
      long connects;
      do {
        abort_unless(!curl_multi_perform(multi, &running), "perform");
        msg = curl_multi_info_read(multi, &left);
        if(!msg && running)
          abort_unless(!curl_multi_poll(multi, NULL, 0, 100, NULL), "poll");
      } while(!msg && running);
      abort_unless(msg && !msg->data.result, "complete transfer");
      abort_unless(msg->easy_handle == e[i == 2 ? 5 : i], "expected A A B");
      if(i == 1)
        abort_unless(!curl_easy_getinfo(e[1], CURLINFO_NUM_CONNECTS,
                                       &connects) && !connects, "reuse A");
    }
    goto unit_test_abort;
  }
  if(testnum == 3245)
    abort_unless(e[1]->conn && e[1]->mstate == MSTATE_CONNECTING,
                 "still negotiating TLS");

  if(testnum == 3241) {
    /* Both hosts are full. Raising the host limit moves the waiters
     * to the total limit. Removing that limit admits one per host. */
    abort_unless(!curl_multi_setopt(multi, CURLMOPT_TIMERDATA, &timeout) &&
                 !curl_multi_setopt(multi, CURLMOPT_TIMERFUNCTION,
                                    t3237_timer), "set timer");
    abort_unless(!curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS,
                                    2L), "limit pool");
    fail_unless(timeout == -1, "lower limit did not need a timer");
    abort_unless(!curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS,
                                    2L), "raise host limit");
    fail_unless(!timeout, "wake event loop on host limit change");
    abort_unless(!curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT,
                                           0, &running), "retry hosts");
    fail_unless(Curl_uint32_bset_count(&multi->pending) == 5, "full pool");
    abort_unless(!curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS,
                                    0L), "unlimited pool");
    fail_unless(!timeout, "wake event loop on total limit change");
    abort_unless(!curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT,
                                           0, &running), "retry pool");
    fail_unless(Curl_uint32_bset_count(&multi->pending) == 3,
                "admit one per destination");
    /* A negative value is an error, yet it removes the limit. */
    timeout = -1;
    fail_unless(curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, -1L) ==
                CURLM_BAD_FUNCTION_ARGUMENT, "reject negative limit");
    fail_unless(!timeout, "wake event loop on removed host limit");
    abort_unless(!curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT,
                                           0, &running), "retry all");
    fail_unless(!Curl_uint32_bset_count(&multi->pending), "admit all");
  }
  else if(total) {
    CURL *polled = NULL;
    abort_unless(!curl_multi_setopt(multi, CURLMOPT_SOCKETDATA, &polled) &&
                 !curl_multi_setopt(multi, CURLMOPT_SOCKETFUNCTION,
                                    t3237_socket), "set socket callback");
    for(i = 0; i < 2; i++) {
      abort_unless(!curl_multi_remove_handle(multi, e[i]), "release slot");
      abort_unless(!curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT,
                                             0, &running), "offer slot");
      abort_unless(e[i ? 5 : 1]->conn, "serve A then B");
      /* An event-based application only drives sockets it was told of. */
      fail_unless(polled == e[i ? 5 : 1], "admitted transfer has no socket");
    }
    fail_unless(e[2]->mstate == MSTATE_PENDING, "A got two turns");
  }
  else {
    /* B's first waiter expires when the pump tries it. Its completion
     * removes the only fresh A waiter. B's next waiter must still run. */
    e[5]->master_mid = e[2]->mid;
    e[5]->sub_xfer_done = t3237_done;
    e[5]->progress.start.tv_sec -= 60;
    abort_unless(!curl_multi_remove_handle(multi, e[1]), "release B");
    abort_unless(!curl_multi_perform(multi, &running), "offer B slot");
    fail_unless(!e[2]->multi && e[6]->conn, "serve B past expired waiter");

    /* Age two A waiters without sleeping. Perform moves an expired
     * waiter to CONNECT first. Socket action runs it immediately. */
    for(i = 3; i <= 4; i++) {
      abort_unless(e[i]->mstate == MSTATE_PENDING, "A must still wait");
      e[i]->progress.start.tv_sec -= 60;
      Curl_expire(e[i], 0, EXPIRE_TIMEOUT);
      if(i == 3)
        abort_unless(!curl_multi_perform(multi, &running) &&
                     !curl_multi_perform(multi, &running), "perform");
      else
        abort_unless(!curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT,
                                               0, &running), "socket action");
      fail_unless(e[i]->mstate == MSTATE_MSGSENT &&
                  e[i]->done == CURLE_OPERATION_TIMEDOUT, "pending timeout");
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
