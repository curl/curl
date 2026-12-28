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
 * Export TLS session tickets with curl_easy_ssls_export and import them into
 * another handle with curl_easy_ssls_import.
 * </DESC>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <curl/curl.h>

struct saved_session {
  unsigned char *shmac;
  size_t shmac_len;
  unsigned char *sdata;
  size_t sdata_len;
};

static CURLcode export_cb(CURL *handle,
                          void *userptr,
                          const char *session_key,
                          const unsigned char *shmac,
                          size_t shmac_len,
                          const unsigned char *sdata,
                          size_t sdata_len,
                          curl_off_t valid_until,
                          int ietf_tls_id,
                          const char *alpn,
                          size_t earlydata_max)
{
  struct saved_session *saved = (struct saved_session *)userptr;
  (void)handle;
  (void)session_key;
  (void)valid_until;
  (void)ietf_tls_id;
  (void)alpn;
  (void)earlydata_max;

  /* Save the first exported session ticket */
  if(!saved->sdata && shmac_len && sdata_len) {
    saved->shmac = malloc(shmac_len);
    saved->sdata = malloc(sdata_len);
    if(saved->shmac && saved->sdata) {
      memcpy(saved->shmac, shmac, shmac_len);
      saved->shmac_len = shmac_len;
      memcpy(saved->sdata, sdata, sdata_len);
      saved->sdata_len = sdata_len;
    }
    else {
      free(saved->shmac);
      free(saved->sdata);
      saved->shmac = NULL;
      saved->sdata = NULL;
      return CURLE_OUT_OF_MEMORY;
    }
  }
  return CURLE_OK;
}

int main(void)
{
  CURLSH *share;
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  share = curl_share_init();
  if(share) {
    CURLSHcode sh = curl_share_setopt(share, CURLSHOPT_SHARE,
                                      CURL_LOCK_DATA_SSL_SESSION);
    if(sh != CURLSHE_OK)
      fprintf(stderr, "curl_share_setopt() failed: %s\n",
              curl_share_strerror(sh));
  }

  curl = curl_easy_init();
  if(curl && share) {
    struct saved_session saved = { NULL, 0, NULL, 0 };

    curl_easy_setopt(curl, CURLOPT_SHARE, share);
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");

    result = curl_easy_perform(curl);
    if(result == CURLE_OK) {
      /* Export TLS session tickets collected during the transfer */
      result = curl_easy_ssls_export(curl, export_cb, &saved);
      if(result != CURLE_OK) {
        free(saved.shmac);
        free(saved.sdata);
        saved.shmac = NULL;
        saved.sdata = NULL;
      }
    }
    curl_easy_cleanup(curl);

    if(saved.sdata) {
      /* Import the saved session ticket into a fresh easy handle */
      CURL *curl2 = curl_easy_init();
      if(curl2) {
        curl_easy_setopt(curl2, CURLOPT_URL, "https://example.com/");
        result = curl_easy_ssls_import(curl2, NULL,
                                       saved.shmac, saved.shmac_len,
                                       saved.sdata, saved.sdata_len);
        if(result == CURLE_OK)
          result = curl_easy_perform(curl2);
        curl_easy_cleanup(curl2);
      }
      free(saved.shmac);
      free(saved.sdata);
    }
  }
  else {
    curl_easy_cleanup(curl);
  }

  curl_share_cleanup(share);
  curl_global_cleanup();
  return (int)result;
}
