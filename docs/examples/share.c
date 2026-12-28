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
 * Share and unshare data across easy handles with custom lock callbacks and
 * user data using the CURLSHOPT_* options.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

struct lock_ctx {
  unsigned long locks;
  unsigned long unlocks;
};

static void lock_cb(CURL *curl, curl_lock_data data, curl_lock_access laccess,
                    void *userptr)
{
  struct lock_ctx *ctx = (struct lock_ctx *)userptr;
  (void)curl;
  (void)data;
  (void)laccess;

  ctx->locks++;
}

static void unlock_cb(CURL *curl, curl_lock_data data, void *userptr)
{
  struct lock_ctx *ctx = (struct lock_ctx *)userptr;
  (void)curl;
  (void)data;

  ctx->unlocks++;
}

int main(void)
{
  CURLSH *share;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  share = curl_share_init();
  if(share) {
    struct lock_ctx ctx = { 0, 0 };
    CURL *curl;

    /* Share DNS and cookie caches, and supply lock callbacks with user data */
    curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
    curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE);
    curl_share_setopt(share, CURLSHOPT_LOCKFUNC, lock_cb);
    curl_share_setopt(share, CURLSHOPT_UNLOCKFUNC, unlock_cb);
    curl_share_setopt(share, CURLSHOPT_USERDATA, &ctx);

    curl = curl_easy_init();
    if(curl) {
      curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
      curl_easy_setopt(curl, CURLOPT_SHARE, share);

      result = curl_easy_perform(curl);
      if(result != CURLE_OK)
        fprintf(stderr, "First transfer failed: %s\n",
                curl_easy_strerror(result));

      curl_easy_cleanup(curl);
    }

    /* Stop sharing cookies between transfers while keeping DNS shared */
    curl_share_setopt(share, CURLSHOPT_UNSHARE, CURL_LOCK_DATA_COOKIE);

    curl = curl_easy_init();
    if(curl) {
      curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
      curl_easy_setopt(curl, CURLOPT_SHARE, share);

      result = curl_easy_perform(curl);
      if(result != CURLE_OK)
        fprintf(stderr, "Second transfer failed: %s\n",
                curl_easy_strerror(result));

      curl_easy_cleanup(curl);
    }

    printf("Lock calls: %lu, unlock calls: %lu\n", ctx.locks, ctx.unlocks);
    curl_share_cleanup(share);
  }

  curl_global_cleanup();
  return (int)result;
}
