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
 * Verify an SFTP server host key against a known_hosts file with a custom
 * matching callback.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

struct ssh_key_ctx {
  int allow_unknown;
};

static int ssh_key_cb(CURL *easy,
                      const struct curl_khkey *knownkey,
                      const struct curl_khkey *foundkey,
                      enum curl_khmatch match,
                      void *clientp)
{
  const struct ssh_key_ctx *ctx = (const struct ssh_key_ctx *)clientp;
  (void)easy;
  (void)knownkey;
  (void)foundkey;

  if(match == CURLKHMATCH_OK)
    return CURLKHSTAT_FINE;

  if(match == CURLKHMATCH_MISSING && ctx->allow_unknown)
    return CURLKHSTAT_FINE_ADD_TO_FILE;

  return CURLKHSTAT_REJECT;
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    struct ssh_key_ctx ctx = { 0 };

    curl_easy_setopt(curl, CURLOPT_URL,
                     "sftp://user@sftp.example.com/file.txt");

    /* Verify server against known_hosts and decide policy via callback */
    curl_easy_setopt(curl, CURLOPT_SSH_KNOWNHOSTS, "known_hosts");
    curl_easy_setopt(curl, CURLOPT_SSH_KEYFUNCTION, ssh_key_cb);
    curl_easy_setopt(curl, CURLOPT_SSH_KEYDATA, &ctx);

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
