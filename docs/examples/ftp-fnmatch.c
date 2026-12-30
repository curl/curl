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
 * Use a custom wildcard matching callback for FTP downloads.
 * </DESC>
 */
#include <stdio.h>
#include <string.h>

#include <curl/curl.h>

struct match_ctx {
  const char *required_suffix;
};

static int fnmatch_cb(void *ptr, const char *pattern, const char *string)
{
  const struct match_ctx *ctx = (const struct match_ctx *)ptr;
  size_t slen = strlen(string);
  size_t suflen = strlen(ctx->required_suffix);
  (void)pattern;

  if(slen >= suflen &&
     !strcmp(string + slen - suflen, ctx->required_suffix))
    return CURL_FNMATCHFUNC_MATCH;

  return CURL_FNMATCHFUNC_NOMATCH;
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    struct match_ctx ctx = { ".txt" };

    curl_easy_setopt(curl, CURLOPT_URL, "ftp://ftp.example.com/pub/*");
    curl_easy_setopt(curl, CURLOPT_WILDCARDMATCH, 1L);

    /* Supply custom wildcard matching logic and context */
    curl_easy_setopt(curl, CURLOPT_FNMATCH_FUNCTION, fnmatch_cb);
    curl_easy_setopt(curl, CURLOPT_FNMATCH_DATA, &ctx);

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
