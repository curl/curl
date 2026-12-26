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
/* <DESC>
 * Inspect connection addresses before sending the request using
 * CURLOPT_PREREQFUNCTION.
 * </DESC>
 */
#include <stdio.h>
#include <string.h>

#include <curl/curl.h>

struct prereq_ctx {
  const char *blocked_ip;
};

static int prereq_cb(void *clientp,
                     char *conn_primary_ip,
                     char *conn_local_ip,
                     int conn_primary_port,
                     int conn_local_port)
{
  const struct prereq_ctx *ctx = (const struct prereq_ctx *)clientp;

  printf("Connected %s:%d -> %s:%d\n",
         conn_local_ip, conn_local_port,
         conn_primary_ip, conn_primary_port);

  if(ctx->blocked_ip && !strcmp(conn_primary_ip, ctx->blocked_ip))
    return CURL_PREREQFUNC_ABORT;

  return CURL_PREREQFUNC_OK;
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    struct prereq_ctx ctx = { "127.0.0.1" };

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");

    /* Inspect the established connection before the request is sent */
    curl_easy_setopt(curl, CURLOPT_PREREQFUNCTION, prereq_cb);
    curl_easy_setopt(curl, CURLOPT_PREREQDATA, &ctx);

    result = curl_easy_perform(curl);
    if(result != CURLE_OK)
      fprintf(stderr, "curl_easy_perform() failed: %s\n",
              curl_easy_strerror(result));

    /* always cleanup */
    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return (int)result;
}
