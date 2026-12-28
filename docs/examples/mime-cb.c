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
 * Stream a base64-encoded MIME part from callbacks using curl_mime_data_cb
 * and curl_mime_encoder.
 * </DESC>
 */
#include <stdio.h>
#include <string.h>

#include <curl/curl.h>

struct part_ctx {
  const char *data;
  size_t size;
  size_t pos;
};

static size_t mime_read_cb(char *buffer, size_t size, size_t nitems, void *arg)
{
  struct part_ctx *ctx = (struct part_ctx *)arg;
  size_t avail = ctx->size - ctx->pos;
  size_t room = size * nitems;
  size_t copy = avail < room ? avail : room;

  if(copy) {
    memcpy(buffer, ctx->data + ctx->pos, copy);
    ctx->pos += copy;
  }
  return copy;
}

static int mime_seek_cb(void *arg, curl_off_t offset, int origin)
{
  struct part_ctx *ctx = (struct part_ctx *)arg;
  if(origin == SEEK_SET && offset >= 0 && (size_t)offset <= ctx->size) {
    ctx->pos = (size_t)offset;
    return CURL_SEEKFUNC_OK;
  }
  return CURL_SEEKFUNC_CANTSEEK;
}

static void mime_free_cb(void *arg)
{
  (void)arg;
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    curl_mime *mime = curl_mime_init(curl);
    if(mime) {
      static const char payload[] = "Callback-streamed MIME payload";
      struct part_ctx ctx;
      curl_mimepart *part;

      ctx.data = payload;
      ctx.size = sizeof(payload) - 1;
      ctx.pos = 0;

      part = curl_mime_addpart(mime);
      curl_mime_name(part, "attachment");
      curl_mime_data_cb(part, (curl_off_t)ctx.size,
                        mime_read_cb, mime_seek_cb, mime_free_cb, &ctx);

      /* Encode the part payload using base64 content-transfer-encoding */
      curl_mime_encoder(part, "base64");

      curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/upload");
      curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);

      result = curl_easy_perform(curl);
      if(result != CURLE_OK)
        fprintf(stderr, "curl_easy_perform() failed: %s\n",
                curl_easy_strerror(result));

      curl_mime_free(mime);
    }

    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return (int)result;
}
