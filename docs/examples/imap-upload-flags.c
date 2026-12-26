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
 * Append a message to an IMAP mailbox with custom flags using
 * CURLOPT_UPLOAD_FLAGS.
 * </DESC>
 */
#include <stdio.h>
#include <string.h>

#include <curl/curl.h>

static const char message[] =
  "From: sender@example.com\r\n"
  "To: recipient@example.com\r\n"
  "Subject: Draft message\r\n"
  "\r\n"
  "Message body.\r\n";

struct upload_ctx {
  size_t pos;
};

static size_t read_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
  struct upload_ctx *ctx = (struct upload_ctx *)userdata;
  size_t len = sizeof(message) - 1;
  size_t avail = len - ctx->pos;
  size_t room = size * nmemb;
  size_t copy = avail < room ? avail : room;

  if(copy) {
    memcpy(ptr, message + ctx->pos, copy);
    ctx->pos += copy;
  }
  return copy;
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    struct upload_ctx ctx = { 0 };

    curl_easy_setopt(curl, CURLOPT_URL, "imap://imap.example.com/Drafts");
    curl_easy_setopt(curl, CURLOPT_USERNAME, "user");
    curl_easy_setopt(curl, CURLOPT_PASSWORD, "secret");
    curl_easy_setopt(curl, CURLOPT_READFUNCTION, read_cb);
    curl_easy_setopt(curl, CURLOPT_READDATA, &ctx);
    curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE,
                     (curl_off_t)(sizeof(message) - 1));

    /* Mark the appended message as Draft and Seen */
    curl_easy_setopt(curl, CURLOPT_UPLOAD_FLAGS,
                     CURLULFLAG_DRAFT | CURLULFLAG_SEEN);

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
