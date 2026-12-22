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

static size_t t3239_pause(char *buf, size_t size, size_t n, void *userp)
{
  bool *paused = userp;
  (void)buf;
  (void)size;
  (void)n;
  *paused = TRUE;
  return CURL_WRITEFUNC_PAUSE;
}

/* Inject a detach after the waiter has joined but before the pump
 * accounts for its turn. Use the internal removal path as in unit3237. */
static int t3239_detach(void *userp, char *remote, char *local,
                        int remote_port, int local_port)
{
  struct Curl_easy *other = userp;
  (void)remote;
  (void)local;
  (void)remote_port;
  (void)local_port;
  if(!other->conn || other->conn->attached_xfers != 2 ||
     Curl_multi_remove_handle(other->multi, other))
    return CURL_PREREQFUNC_ABORT;
  return CURL_PREREQFUNC_OK;
}

/* The proxy may close a connection without any reply when its own one to the
 * server went away. TRUE if this ended `data` before it got a stream. */
static bool t3239_no_reply(struct Curl_multi *multi, struct Curl_easy *data)
{
  int left;
  CURLMsg *msg = curl_multi_info_read(multi, &left);
  return msg && msg->easy_handle == data &&
         msg->data.result == CURLE_GOT_NOTHING;
}

static CURLcode test_unit3239(const char *arg)
{
  struct Curl_multi *multi;
  struct Curl_easy *e[6] = { NULL };
  bool turn = testnum == 3247;
  bool misfit = testnum == 3250;
  /* The last one is the waiter that can use the freed stream. */
  size_t count = misfit ? 4 : CURL_ARRAYSIZE(e);
  int tries = 0;
  bool paused[2] = { FALSE, FALSE };
  int running;
  size_t i;
  CURLcode result;

  global_init(CURL_GLOBAL_ALL);
  multi = curl_multi_init();
  abort_unless(multi &&
               !curl_multi_setopt(multi, CURLMOPT_MAX_CONCURRENT_STREAMS, 2L),
               "two streams");
  for(i = 0; i < count; i++) {
    e[i] = curl_easy_init();
    abort_unless(e[i] && !curl_easy_setopt(e[i], CURLOPT_URL, arg) &&
                 !curl_easy_setopt(e[i], CURLOPT_HTTP_VERSION,
                                   CURL_HTTP_VERSION_2_0) &&
                 !curl_easy_setopt(e[i], CURLOPT_TIMEOUT, 30L), "options");
    if(i < 2)
      abort_unless(!curl_easy_setopt(e[i], CURLOPT_PIPEWAIT, 1L) &&
                   !curl_easy_setopt(e[i], CURLOPT_WRITEFUNCTION,
                                     t3239_pause) &&
                   !curl_easy_setopt(e[i], CURLOPT_WRITEDATA, &paused[i]),
                   "hold two streams");
    else if(turn && i == 2)
      abort_unless(!curl_easy_setopt(e[i], CURLOPT_URL, libtest_arg2) &&
                   !curl_easy_setopt(e[i], CURLOPT_CONNECT_ONLY, 1L), "hold");
    else if(turn && i == 3)
      abort_unless(!curl_easy_setopt(e[i], CURLOPT_PREREQFUNCTION,
                                     t3239_detach) &&
                   !curl_easy_setopt(e[i], CURLOPT_PREREQDATA, e[1]), "join");
    else if(misfit && i == 2)
      abort_unless(!curl_easy_setopt(e[i], CURLOPT_INTERFACE, libtest_arg2),
                   "other interface");
    else if(!misfit && (turn || i < 5))
      abort_unless(!curl_easy_setopt(e[i], CURLOPT_FRESH_CONNECT, 1L), "new");
    abort_unless(!curl_multi_add_handle(multi, e[i]), "add transfer");
    if(i == 1) {
      /* No connection limit yet. Only PIPEWAIT can park this transfer. */
      abort_unless(!curl_multi_perform(multi, &running) &&
                   e[1]->mstate == MSTATE_PENDING, "wait for upgrade");
      if(testnum == 3242) {
        abort_unless(!curl_multi_setopt(multi, CURLMOPT_PIPELINING,
                                        CURLPIPE_NOTHING), "disable sharing");
        abort_unless(!curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT,
                                               0, &running), "retry");
        fail_unless(e[1]->conn && e[1]->conn != e[0]->conn,
                    "no need to wait for upgrade");
        goto unit_test_abort;
      }
      if(testnum == 3249) {
        struct connectdata *old_conn = e[0]->conn;
        /* Keep the first transfer from completing negotiation on its own. */
        abort_unless(old_conn && !curl_easy_pause(e[0], CURLPAUSE_ALL),
                     "pause negotiation");
        abort_unless(!curl_multi_setopt(multi, CURLMOPT_NETWORK_CHANGED,
                                        (long)CURLMNWC_CLEAR_CONNS),
                     "clear connections after network change");
        abort_unless(!curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT,
                                               0, &running), "retry");
        fail_unless(e[1]->conn && e[1]->conn != old_conn,
                    "do not wait for a connection marked no-reuse");
        goto unit_test_abort;
      }
      while(!paused[0] || !paused[1]) {
        if(running != 2 && !paused[0] && !paused[1] && ++tries < 10 &&
           t3239_no_reply(multi, e[0])) {
          /* no stream to lose yet, start over */
          abort_unless(!curl_multi_remove_handle(multi, e[1]) &&
                       !curl_multi_remove_handle(multi, e[0]) &&
                       !curl_multi_add_handle(multi, e[0]) &&
                       !curl_multi_add_handle(multi, e[1]) &&
                       !curl_multi_perform(multi, &running) &&
                       e[1]->mstate == MSTATE_PENDING, "start over");
        }
        abort_unless(running == 2, "lost a stream");
        abort_unless(!curl_multi_poll(multi, NULL, 0, 100, NULL) &&
                     !curl_multi_perform(multi, &running), "run streams");
      }
      abort_unless(e[0]->conn && e[0]->conn == e[1]->conn &&
                   e[0]->conn->bits.multiplex, "share upgraded connection");
      abort_unless(!curl_multi_setopt(multi, turn ?
                                      CURLMOPT_MAX_TOTAL_CONNECTIONS :
                                      CURLMOPT_MAX_HOST_CONNECTIONS,
                                      turn ? 2L : 1L), "limit connections");
    }
  }
  if(turn) {
    /* Fill both slots. The stream waiter and the fresh queue both
     * wait on the total limit. Free one stream and one whole slot. */
    do {
      abort_unless(!curl_multi_perform(multi, &running), "connect");
      if(running == 6)
        abort_unless(!curl_multi_poll(multi, NULL, 0, 100, NULL), "poll");
    } while(running == 6);
    abort_unless(e[2]->mstate == MSTATE_MSGSENT && !e[2]->done, "full pool");
    abort_unless(!curl_multi_remove_handle(multi, e[0]) &&
                 !curl_multi_remove_handle(multi, e[2]), "release");
    /* One stream and one total slot were released: two waiters are scheduled
     * and one fresh waiter stays pending. */
    abort_unless(Curl_uint32_bset_count(&multi->pending) == 1,
                 "schedule stream and slot waiters");
    abort_unless(!curl_multi_perform(multi, &running), "offer turn");
    abort_unless(!e[1]->multi && e[3]->conn &&
                 e[3]->conn->attached_xfers == 1, "only joiner left");
    fail_unless(e[4]->conn, "stream reuse consumed the turn");
    goto unit_test_abort;
  }
  abort_unless(!curl_multi_perform(multi, &running) &&
               Curl_uint32_bset_count(&multi->pending) == count - 2,
               "all others wait");
  if(testnum == 3243)
    abort_unless(!curl_multi_setopt(multi, CURLMOPT_MAX_CONCURRENT_STREAMS,
                                    3L), "raise limit");
  else
    abort_unless(!curl_multi_remove_handle(multi, e[0]), "free one stream");
  abort_unless(!curl_multi_perform(multi, &running), "offer stream");
  fail_unless(e[count - 1]->conn && e[count - 1]->conn == e[1]->conn,
              "reuse free stream");
  if(misfit)
    fail_unless(!e[2]->conn, "the other one still waits");
  else
    fail_unless(Curl_uint32_bset_count(&multi->pending) == 3,
                "fresh waiters");

unit_test_abort:
  if(multi)
    curl_multi_cleanup(multi);
  for(i = 0; i < CURL_ARRAYSIZE(e); i++)
    curl_easy_cleanup(e[i]);
  curl_global_cleanup();
  return (CURLcode)unitfail;
}
