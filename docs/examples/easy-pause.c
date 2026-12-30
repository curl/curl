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
 * Pause a transfer from the write callback and unpause it with
 * curl_easy_pause.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

struct pause_ctx {
  int paused_once;
  int is_paused;
};

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
  struct pause_ctx *ctx = (struct pause_ctx *)userdata;
  size_t total = size * nmemb;

  if(!ctx->paused_once) {
    /* Pause receiving on the first chunk; libcurl retries this data later */
    ctx->paused_once = 1;
    ctx->is_paused = 1;
    return CURL_WRITEFUNC_PAUSE;
  }

  return fwrite(ptr, 1, total, stdout);
}

int main(void)
{
  CURLM *multi;
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  multi = curl_multi_init();
  curl = curl_easy_init();
  if(multi && curl) {
    struct pause_ctx ctx = { 0, 0 };
    int still_running = 1;

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &ctx);

    curl_multi_add_handle(multi, curl);

    while(still_running) {
      CURLMcode mresult = curl_multi_perform(multi, &still_running);
      if(mresult != CURLM_OK) {
        fprintf(stderr, "curl_multi_perform() failed: %s\n",
                curl_multi_strerror(mresult));
        break;
      }

      if(ctx.is_paused) {
        /* Resume the paused transfer */
        ctx.is_paused = 0;
        curl_easy_pause(curl, CURLPAUSE_CONT);
      }
      else if(still_running) {
        mresult = curl_multi_poll(multi, NULL, 0, 1000, NULL);
        if(mresult != CURLM_OK)
          break;
      }
    }

    curl_multi_remove_handle(multi, curl);
  }

  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return 0;
}
