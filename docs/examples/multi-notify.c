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
 * Enable and disable multi handle notifications with
 * curl_multi_notify_enable and curl_multi_notify_disable.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

struct notify_ctx {
  int completed;
};

static void notify_cb(CURLM *multi,
                      unsigned int notification,
                      CURL *easy,
                      void *notifyp)
{
  struct notify_ctx *ctx = (struct notify_ctx *)notifyp;
  (void)easy;

  if(notification == CURLMNOTIFY_INFO_READ) {
    struct CURLMsg *msg;
    int msgs_left;
    do {
      msg = curl_multi_info_read(multi, &msgs_left);
      if(msg && msg->msg == CURLMSG_DONE) {
        ctx->completed++;
        printf("Transfer done: %s\n", curl_easy_strerror(msg->data.result));
      }
    } while(msg);
  }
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
    struct notify_ctx ctx = { 0 };
    int still_running = 1;

    curl_multi_setopt(multi, CURLMOPT_NOTIFYFUNCTION, notify_cb);
    curl_multi_setopt(multi, CURLMOPT_NOTIFYDATA, &ctx);

    /* Enable INFO_READ notifications on the multi handle */
    curl_multi_notify_enable(multi, CURLMNOTIFY_INFO_READ);

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
    curl_multi_add_handle(multi, curl);

    while(still_running) {
      CURLMcode mresult = curl_multi_perform(multi, &still_running);
      if(mresult != CURLM_OK)
        break;
      if(still_running) {
        mresult = curl_multi_poll(multi, NULL, 0, 1000, NULL);
        if(mresult != CURLM_OK)
          break;
      }
    }

    /* Disable notifications again */
    curl_multi_notify_disable(multi, CURLMNOTIFY_INFO_READ);

    curl_multi_remove_handle(multi, curl);
    printf("Completed transfers observed: %d\n", ctx.completed);
  }

  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_global_cleanup();
  return 0;
}
