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

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

/* This relays the data between libcurl and the server, in the same thread.
   It only works if libcurl never waits for the socket to become writable. */

#define T2645_SIZE 1000000

static size_t t2645_read_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  static const char line[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n";
  size_t *sent = userp;
  size_t len = CURLMIN(size * nmemb, T2645_SIZE - *sent);
  size_t i;

  for(i = 0; i < len; i++)
    ptr[i] = line[(*sent + i) % CURL_CSTRLEN(line)];
  *sent += len;
  return len;
}

static int t2645_sockopt_cb(void *clientp, curl_socket_t sock,
                            curlsocktype purpose)
{
  int size = 4096;

  (void)clientp;
  (void)purpose;
  if(setsockopt(sock, SOL_SOCKET, SO_SNDBUF, (void *)&size, sizeof(size)))
    return CURL_SOCKOPT_ERROR;
  return CURL_SOCKOPT_OK;
}

static curl_socket_t t2645_connect(const char *ip, unsigned short port)
{
  struct sockaddr_in sa;
  curl_socket_t sock = CURL_SOCKET(AF_INET, SOCK_STREAM, 0);

  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  if((sock != CURL_SOCKET_BAD) &&
     (!curlx_inet_pton(PTON_V4, ip, &sa.sin_addr) ||
      connect(sock, (struct sockaddr *)&sa, sizeof(sa)))) {
    sclose(sock);
    sock = CURL_SOCKET_BAD;
  }
  return sock;
}

static curl_socket_t t2645_listen(unsigned short *port)
{
  struct sockaddr_in sa;
  curl_socklen_t len = sizeof(sa);
  curl_socket_t sock = CURL_SOCKET(AF_INET, SOCK_STREAM, 0);

  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if((sock != CURL_SOCKET_BAD) &&
     (bind(sock, (struct sockaddr *)&sa, sizeof(sa)) || listen(sock, 1) ||
      getsockname(sock, (struct sockaddr *)&sa, &len))) {
    sclose(sock);
    sock = CURL_SOCKET_BAD;
  }
  *port = ntohs(sa.sin_port);
  return sock;
}

static bool t2645_relay(curl_socket_t from, curl_socket_t to)
{
  char buf[4096];
  ssize_t nread = sread(from, buf, sizeof(buf));
  ssize_t nsent = 0;
  int waits = 0;

  /* curl_multi_poll() makes these sockets non-blocking on Windows */
  if(nread < 0)
    return SOCK_EAGAIN(SOCKERRNO);

  while(nsent < nread) {
    ssize_t n = swrite(to, buf + nsent, (size_t)(nread - nsent));
    if(n > 0)
      nsent += n;
    else if((n < 0) && SOCK_EAGAIN(SOCKERRNO) && (waits++ < 1000))
      curlx_wait_ms(1);
    else
      return FALSE;
  }
  return nread > 0;
}

/* Expected args: URL IP PORT */
static CURLcode test_lib2645(const char *URL)
{
  CURL *curl = NULL;
  CURLM *multi = NULL;
  CURLMsg *msg;
  CURLcode result = CURLE_OK;
  struct curl_slist *connect_to = NULL;
  struct curl_waitfd fds[2];
  unsigned int nfds = 2;
  curl_socket_t listener = CURL_SOCKET_BAD;
  curl_socket_t client = CURL_SOCKET_BAD;
  curl_socket_t server = CURL_SOCKET_BAD;
  curl_off_t server_port;
  unsigned short port = 0;
  char target[32];
  size_t sent = 0;
  int running = 1;
  int num;

  if(curlx_str_number(&libtest_arg3, &server_port, 0xffff))
    return TEST_ERR_USAGE;

  global_init(CURL_GLOBAL_ALL);

  listener = t2645_listen(&port);
  server = t2645_connect(libtest_arg2, (unsigned short)server_port);
  curl_msnprintf(target, sizeof(target), "::127.0.0.1:%hu", port);
  connect_to = curl_slist_append(NULL, target);
  if((listener == CURL_SOCKET_BAD) || (server == CURL_SOCKET_BAD) ||
     !connect_to) {
    curl_mfprintf(stderr, "cannot set up the relay\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }

  easy_init(curl);
  multi_init(multi);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_CONNECT_TO, connect_to);
  easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, t2645_sockopt_cb);
  easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
  easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
  easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  easy_setopt(curl, CURLOPT_READFUNCTION, t2645_read_cb);
  easy_setopt(curl, CURLOPT_READDATA, &sent);
  easy_setopt(curl, CURLOPT_INFILESIZE, (long)T2645_SIZE);
  easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
  easy_setopt(curl, CURLOPT_HEADER, 1L);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  multi_add_handle(multi, curl);

  memset(fds, 0, sizeof(fds));
  fds[0].fd = listener;
  fds[0].events = CURL_WAIT_POLLIN;
  fds[1].fd = server;
  fds[1].events = CURL_WAIT_POLLIN;

  multi_perform(multi, &running);
  while(running) {
    bool ok = TRUE;

    multi_poll(multi, fds, nfds, 1000, &num);
    if(client == CURL_SOCKET_BAD) {
      if(fds[0].revents) {
        client = CURL_ACCEPT(listener, NULL, NULL);
        fds[0].fd = client;
        ok = (client != CURL_SOCKET_BAD);
      }
    }
    else {
      if(fds[0].revents)
        ok = t2645_relay(client, server);
      if((nfds == 2) && fds[1].revents && !t2645_relay(server, client))
        nfds = 1;
    }
    if(!ok) {
      curl_mfprintf(stderr, "the relay failed\n");
      result = TEST_ERR_FAILURE;
      goto test_cleanup;
    }
    multi_perform(multi, &running);
  }

  msg = curl_multi_info_read(multi, &num);
  result = msg ? msg->data.result : TEST_ERR_MAJOR_BAD;

test_cleanup:
  curl_multi_remove_handle(multi, curl);
  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_slist_free_all(connect_to);
  if(client != CURL_SOCKET_BAD)
    sclose(client);
  if(server != CURL_SOCKET_BAD)
    sclose(server);
  if(listener != CURL_SOCKET_BAD)
    sclose(listener);
  curl_global_cleanup();
  return result;
}
