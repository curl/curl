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
/*
 * This test multiplexes two uploads and plays the server itself. One is
 * endless, the other one is read to its end but does not fit in the window,
 * which the server never extends. Both get a complete 307 and their streams
 * are not reset by the server. Both transfers must end without an error, also
 * the one whose stream gets reset while the other one is being processed.
 */

#include "first.h"

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#define T2644_NUM 2
#define T2644_SIZE 65536 /* one more than the window */

/* SETTINGS, then HEADERS with ":status: 307" and DATA with END_STREAM for
   stream 1 and for stream 3 */
static const unsigned char t2644_reply[] = {
  0, 0, 0, 4, 0, 0, 0, 0, 0,
  0, 0, 5, 1, 4, 0, 0, 0, 1, 0x08, 3, '3', '0', '7',
  0, 0, 5, 1, 4, 0, 0, 0, 3, 0x08, 3, '3', '0', '7',
  0, 0, 1, 0, 1, 0, 0, 0, 1, 'a',
  0, 0, 1, 0, 1, 0, 0, 0, 3, 'b'
};

struct t2644_upload {
  long size; /* -1 for endless */
  long nread;
};

/* The server reads nothing. The endless upload sends single bytes, to not
   fill the socket buffers before the other request is sent. */
static size_t t2644_read_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
  struct t2644_upload *up = userp;
  size_t len = (up->size < 0) ? 1 : size * nmemb;

  memset(ptr, 'x', len);
  up->nread += (long)len;
  return len;
}

static curl_socket_t t2644_listen(unsigned short *port)
{
  struct sockaddr_in sa;
  curl_socklen_t len = sizeof(sa);
  curl_socket_t sock = CURL_SOCKET(AF_INET, SOCK_STREAM, 0);

  if(sock == CURL_SOCKET_BAD)
    return sock;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if(bind(sock, (struct sockaddr *)&sa, sizeof(sa)) || listen(sock, 1) ||
     getsockname(sock, (struct sockaddr *)&sa, &len)) {
    sclose(sock);
    return CURL_SOCKET_BAD;
  }
  *port = ntohs(sa.sin_port);
  return sock;
}

static CURLcode test_lib2644(const char *URL)
{
  CURLM *multi = NULL;
  CURL *curl[T2644_NUM] = { NULL };
  struct t2644_upload up[T2644_NUM] = { { -1, 0 }, { T2644_SIZE, 0 } };
  CURLcode result = CURLE_OK;
  curl_socket_t server = CURL_SOCKET_BAD;
  curl_socket_t listener;
  unsigned short port = 0;
  char url[64];
  int running;
  int i;

  (void)URL;

  start_test_timing();

  global_init(CURL_GLOBAL_ALL);

  listener = t2644_listen(&port);
  if(listener == CURL_SOCKET_BAD) {
    curl_mfprintf(stderr, "cannot listen\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  curl_msnprintf(url, sizeof(url), "http://127.0.0.1:%hu/", port);

  multi_init(multi);
  for(i = 0; i < T2644_NUM; i++) {
    easy_init(curl[i]);
    easy_setopt(curl[i], CURLOPT_URL, url);
    easy_setopt(curl[i], CURLOPT_VERBOSE, 1L);
    easy_setopt(curl[i], CURLOPT_HTTP_VERSION,
                CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE);
    easy_setopt(curl[i], CURLOPT_PIPEWAIT, 1L);
    easy_setopt(curl[i], CURLOPT_UPLOAD, 1L);
    easy_setopt(curl[i], CURLOPT_READFUNCTION, t2644_read_cb);
    easy_setopt(curl[i], CURLOPT_READDATA, &up[i]);
    easy_setopt(curl[i], CURLOPT_INFILESIZE, up[i].size);
    easy_setopt(curl[i], CURLOPT_TIMEOUT, 10L);
    multi_add_handle(multi, curl[i]);
  }

  do {
    CURLMsg *msg;
    int num;

    multi_perform(multi, &running);
    abort_on_test_timeout();

    if((server == CURL_SOCKET_BAD) && up[0].nread &&
       (up[1].nread == up[1].size)) {
      server = CURL_ACCEPT(listener, NULL, NULL);
      if((server == CURL_SOCKET_BAD) ||
         (swrite(server, t2644_reply, sizeof(t2644_reply)) !=
          (ssize_t)sizeof(t2644_reply))) {
        curl_mfprintf(stderr, "cannot reply\n");
        result = TEST_ERR_FAILURE;
        goto test_cleanup;
      }
    }

    /* !checksrc! disable EQUALSNULL 1 */
    while((msg = curl_multi_info_read(multi, &num)) != NULL) {
      long status = 0;
      curl_easy_getinfo(msg->easy_handle, CURLINFO_RESPONSE_CODE, &status);
      curl_mfprintf(stderr, "result %d, status %ld\n",
                    (int)msg->data.result, status);
      if(msg->data.result)
        result = msg->data.result;
      else if(status != 307)
        result = TEST_ERR_FAILURE;
    }

    if(running)
      multi_poll(multi, NULL, 0, 1000, &num);
  } while(running);

test_cleanup:
  for(i = 0; i < T2644_NUM; i++) {
    curl_multi_remove_handle(multi, curl[i]);
    curl_easy_cleanup(curl[i]);
  }
  curl_multi_cleanup(multi);
  if(server != CURL_SOCKET_BAD)
    sclose(server);
  if(listener != CURL_SOCKET_BAD)
    sclose(listener);
  curl_global_cleanup();
  return result;
}
