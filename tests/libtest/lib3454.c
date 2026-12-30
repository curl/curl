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

/* The second request reuses the connection of the first one, but sending on
   it fails. It must be sent again on a new connection. */

struct t3454_ctx {
  CURL *curl;
  int calls;
};

static int t3454_prereq(void *clientp, char *remote_ip, char *local_ip,
                        int remote_port, int local_port)
{
  struct t3454_ctx *ctx = (struct t3454_ctx *)clientp;
  curl_socket_t sock;
  (void)remote_ip;
  (void)local_ip;
  (void)remote_port;
  (void)local_port;

  if((++ctx->calls == 2) &&
     !curl_easy_getinfo(ctx->curl, CURLINFO_ACTIVESOCKET, &sock))
    shutdown(sock, SHUT_WR);
  return CURL_PREREQFUNC_OK;
}

static CURLcode test_lib3454(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  struct t3454_ctx ctx;

  memset(&ctx, 0, sizeof(ctx));

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);
  ctx.curl = curl;

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_POSTFIELDS, "hello");
  easy_setopt(curl, CURLOPT_PREREQFUNCTION, t3454_prereq);
  easy_setopt(curl, CURLOPT_PREREQDATA, &ctx);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  result = curl_easy_perform(curl);
  if(!result)
    result = curl_easy_perform(curl);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
