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
 * Receive interleaved RTP data over an RTSP connection using
 * CURLOPT_INTERLEAVEFUNCTION.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

struct rtp_ctx {
  unsigned long packets;
};

static size_t interleave_cb(void *ptr, size_t size, size_t nmemb,
                            void *userdata)
{
  struct rtp_ctx *ctx = (struct rtp_ctx *)userdata;
  size_t total = size * nmemb;
  (void)ptr;

  ctx->packets++;
  printf("Received interleaved RTP packet #%lu (%lu bytes)\n",
         ctx->packets, (unsigned long)total);
  return total;
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    struct rtp_ctx ctx = { 0 };

    curl_easy_setopt(curl, CURLOPT_URL, "rtsp://rtsp.example.com/media");
    curl_easy_setopt(curl, CURLOPT_RTSP_REQUEST, CURL_RTSPREQ_RECEIVE);

    /* Handle interleaved binary RTP data arriving on the RTSP connection */
    curl_easy_setopt(curl, CURLOPT_INTERLEAVEFUNCTION, interleave_cb);
    curl_easy_setopt(curl, CURLOPT_INTERLEAVEDATA, &ctx);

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
