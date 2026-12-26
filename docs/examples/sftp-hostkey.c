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
 * Verify an SFTP server host key using CURLOPT_SSH_HOSTKEYFUNCTION.
 * </DESC>
 */
#include <stdio.h>
#include <string.h>

#include <curl/curl.h>

struct hostkey_ctx {
  int required_keytype;
};

#define VALID_KEY "0123456789ABCDEF"

static int hostkey_cb(void *clientp,
                      int keytype,
                      const char *key,
                      size_t keylen)
{
  const struct hostkey_ctx *ctx = (const struct hostkey_ctx *)clientp;
  (void)key;

  printf("Received SSH host key: type=%d, len=%lu\n",
         keytype, (unsigned long)keylen);

  if(keytype == ctx->required_keytype &&
     (keylen == strlen(VALID_KEY) &&
      !memcmp(VALID_KEY, key, keylen)))
    return CURLKHMATCH_OK;

  return CURLKHMATCH_MISMATCH;
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    struct hostkey_ctx ctx = { CURLKHTYPE_ED25519 };

    curl_easy_setopt(curl, CURLOPT_URL,
                     "sftp://user@sftp.example.com/file.txt");

    /* Vet the raw SSH host key via callback */
    curl_easy_setopt(curl, CURLOPT_SSH_HOSTKEYFUNCTION, hostkey_cb);
    curl_easy_setopt(curl, CURLOPT_SSH_HOSTKEYDATA, &ctx);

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
