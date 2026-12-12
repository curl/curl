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
 * A wildcard download with a chunk end callback moves to another connection
 * between two files. The next transfer on that connection must not assume it
 * is still in the directory it was in before the wildcard download used it.
 *
 * The test FTP server serves a single control connection at a time. The
 * second connection to the same URL host is therefore sent to the IPv6 FTP
 * server.
 */

#ifdef USE_IPV6

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

/* pause the wildcard transfer at the first file to keep its connection busy */
static size_t t3709_write_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  int *paused = userp;
  (void)ptr;
  if(!*paused) {
    *paused = 1;
    return CURL_WRITEFUNC_PAUSE;
  }
  return size * nmemb;
}

static long t3709_chunk_end(void *ptr)
{
  (void)ptr;
  return CURL_CHUNK_END_FUNC_OK;
}

/* connect to the IPv6 server instead of the IPv4 address of the URL */
static curl_socket_t t3709_opensocket(void *clientp, curlsocktype purpose,
                                      struct curl_sockaddr *addr)
{
  (void)purpose;
  if(addr->family == AF_INET) {
    const struct sockaddr_in6 *sa6 = clientp;
    addr->family = AF_INET6;
    addr->addrlen = (unsigned int)sizeof(*sa6);
#if defined(CURL_HAVE_DIAG) && !defined(__clang__)
/* GCC sometimes gets confused about the ftp_state_names[] access */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-bounds"
#endif
    memcpy((void *)&addr->addr, sa6, sizeof(*sa6));
#if defined(CURL_HAVE_DIAG) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
  }
  return CURL_SOCKET(addr->family, addr->socktype, addr->protocol);
}

/* run until the transfer is done or until 'stop' gets set */
static CURLcode t3709_run(CURLM *multi, CURL *curl, const int *stop)
{
  CURLcode result = CURLE_OK;

  for(;;) {
    CURLMsg *msg;
    int running;
    int num;

    multi_perform(multi, &running);
    abort_on_test_timeout();

    msg = curl_multi_info_read(multi, &num);
    if(msg && (msg->msg == CURLMSG_DONE) && (msg->easy_handle == curl)) {
      result = msg->data.result;
      if(!result && stop) {
        curl_mfprintf(stderr, "transfer ended without getting paused\n");
        result = TEST_ERR_FAILURE;
      }
      break;
    }
    if(stop && *stop)
      break;

    multi_poll(multi, NULL, 0, TEST_HANG_TIMEOUT, &num);
  }

test_cleanup:
  return result;
}
#endif

/* Expected args: WILDCARD-URL FILE-URL FTP6PORT */
static CURLcode test_lib3709(const char *URL)
{
#ifdef USE_IPV6
  CURLM *multi = NULL;
  CURL *wildcard = NULL;
  CURL *single = NULL;
  CURLcode result = CURLE_OK;
  struct sockaddr_in6 sa6;
  curl_off_t port;
  int paused = 0;

  memset(&sa6, 0, sizeof(sa6));
  sa6.sin6_family = AF_INET6;
  if(!libtest_arg2 || !libtest_arg3 ||
     curlx_str_number(&libtest_arg3, &port, 0xffff) ||
     (curlx_inet_pton(PTON_V6, "::1", &sa6.sin6_addr) <= 0)) {
    curl_mfprintf(stderr, "bad arguments\n");
    return TEST_ERR_MAJOR_BAD;
  }
  sa6.sin6_port = htons((unsigned short)port);

  start_test_timing();

  global_init(CURL_GLOBAL_ALL);
  multi_init(multi);
  easy_init(wildcard);
  easy_init(single);

  easy_setopt(wildcard, CURLOPT_URL, URL);
  easy_setopt(wildcard, CURLOPT_WILDCARDMATCH, 1L);
  easy_setopt(wildcard, CURLOPT_CHUNK_END_FUNCTION, t3709_chunk_end);
  easy_setopt(wildcard, CURLOPT_WRITEFUNCTION, t3709_write_cb);
  easy_setopt(wildcard, CURLOPT_WRITEDATA, &paused);

  easy_setopt(single, CURLOPT_URL, libtest_arg2);
  easy_setopt(single, CURLOPT_OPENSOCKETFUNCTION, t3709_opensocket);
  easy_setopt(single, CURLOPT_OPENSOCKETDATA, &sa6);

  /* the wildcard transfer lists the directory on the first connection and
     stops in its first file */
  multi_add_handle(multi, wildcard);
  result = t3709_run(multi, wildcard, &paused);
  if(result)
    goto test_cleanup;

  /* make it leave that connection after this file */
  multi_setopt(multi, CURLMOPT_NETWORK_CHANGED, CURLMNWC_CLEAR_CONNS);

  /* get a file from another directory on a second connection */
  multi_add_handle(multi, single);
  result = t3709_run(multi, single, NULL);
  if(result)
    goto test_cleanup;
  multi_remove_handle(multi, single);

  /* the wildcard transfer gets its second file on the second connection */
  result = curl_easy_pause(wildcard, CURLPAUSE_CONT);
  if(result)
    goto test_cleanup;
  result = t3709_run(multi, wildcard, NULL);
  if(result)
    goto test_cleanup;
  multi_remove_handle(multi, wildcard);

  /* getting the same file again needs to change directory first */
  multi_add_handle(multi, single);
  result = t3709_run(multi, single, NULL);

test_cleanup:
  curl_multi_remove_handle(multi, wildcard);
  curl_multi_remove_handle(multi, single);
  curl_easy_cleanup(wildcard);
  curl_easy_cleanup(single);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return result;
#else
  (void)URL;
  curl_mfprintf(stderr, "Missing support\n");
  return CURLE_UNSUPPORTED_PROTOCOL;
#endif
}
