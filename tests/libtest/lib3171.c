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
#include "first.h"

/*
 * Send a MIME part of unknown size over SMTP, sized so that the mime reader
 * sees the end of the data with only a few bytes left in the upload buffer.
 * CURL_SMALLREQSEND keeps the buffer from being drained between the reads.
 */

static size_t t3171_left;

static size_t t3171_read_cb(char *ptr, size_t size, size_t nmemb,
                            void *userp)
{
  size_t len = size * nmemb;

  (void)userp;
  if(len > t3171_left)
    len = t3171_left;
  memset(ptr, 'a', len);
  t3171_left -= len;
  return len;
}

static CURLcode test_lib3171(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  curl_mime *mime = NULL;
  curl_mimepart *part;
  struct curl_slist *recipients = NULL;

  /* the MIME headers and the closing boundary add 215 bytes, leaving 2 bytes
     of the 16384 bytes upload buffer for the read that sees the end */
  t3171_left = 16167;

  if(curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) {
    curl_mfprintf(stderr, "curl_global_init() failed\n");
    return TEST_ERR_MAJOR_BAD;
  }

  curl = curl_easy_init();
  if(!curl) {
    curl_mfprintf(stderr, "curl_easy_init() failed\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }

  mime = curl_mime_init(curl);
  if(!mime) {
    curl_mfprintf(stderr, "curl_mime_init() failed\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  part = curl_mime_addpart(mime);
  if(!part) {
    curl_mfprintf(stderr, "curl_mime_addpart() failed\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  result = curl_mime_data_cb(part, -1, t3171_read_cb, NULL, NULL, NULL);
  if(result) {
    curl_mfprintf(stderr, "curl_mime_data_cb() failed\n");
    goto test_cleanup;
  }

  recipients = curl_slist_append(NULL, "someone@example.com");
  if(!recipients) {
    curl_mfprintf(stderr, "curl_slist_append() failed\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_MAIL_FROM, "somebody@example.com");
  easy_setopt(curl, CURLOPT_MAIL_RCPT, recipients);
  easy_setopt(curl, CURLOPT_MIMEPOST, mime);
  easy_setopt(curl, CURLOPT_UPLOAD_BUFFERSIZE, 16384L);
  easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)TEST_HANG_TIMEOUT);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  result = curl_easy_perform(curl);

test_cleanup:

  curl_easy_cleanup(curl);
  curl_mime_free(mime);
  curl_slist_free_all(recipients);
  curl_global_cleanup();

  return result;
}
