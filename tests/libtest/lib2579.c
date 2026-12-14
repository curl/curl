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

#define uploadsize_2579 540000

static int xfer2579(void *clientp,
                   curl_off_t dltotal,
                   curl_off_t dlnow,
                   curl_off_t ultotal,
                   curl_off_t ulnow)
{
  (void)clientp;
  (void)dltotal;
  (void)dlnow;
  (void)ultotal;
  (void)ulnow;
  curlx_wait_ms(50);
  curl_mfprintf(stderr, "wait 50 milliseconds\n");
  return 0;
}


static CURLcode test_lib2579(const char *URL)
{
  static char *testbuf;

  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  curl_mime *mime = NULL;
  curl_mimepart *part;
  struct curl_slist *recipients = NULL;

  testbuf = curlx_malloc(uploadsize_2579);
  if(!testbuf)
    return TEST_ERR_MAJOR_BAD;

  /* fill up the buffer */
  memset(testbuf, 'A', uploadsize_2579);

  if(curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) {
    curl_mfprintf(stderr, "curl_global_init() failed\n");
    return TEST_ERR_MAJOR_BAD;
  }

  curl_global_trace("all");

  curl = curl_easy_init();
  if(!curl) {
    curl_mfprintf(stderr, "curl_easy_init() failed\n");
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }

  /* Build mime structure. */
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
  result = curl_mime_filename(part, "myfile.jpg");
  if(result) {
    curl_mfprintf(stderr, "curl_mime_filename() failed\n");
    goto test_cleanup;
  }
  result = curl_mime_type(part, "image/jpeg");
  if(result) {
    curl_mfprintf(stderr, "curl_mime_type() failed\n");
    goto test_cleanup;
  }
  result = curl_mime_data(part, testbuf, uploadsize_2579);
  if(result) {
    curl_mfprintf(stderr, "curl_mime_data() failed\n");
    goto test_cleanup;
  }
  result = curl_mime_encoder(part, "base64");
  if(result) {
    curl_mfprintf(stderr, "curl_mime_encoder() failed\n");
    goto test_cleanup;
  }

  /* Prepare recipients. */
  recipients = curl_slist_append(NULL, "someone@example.com");
  if(!recipients) {
    curl_mfprintf(stderr, "curl_slist_append() failed\n");
    goto test_cleanup;
  }

  /* First set the URL that is about to receive our mime mail. */
  easy_setopt(curl, CURLOPT_URL, URL);

  /* Set sender. */
  easy_setopt(curl, CURLOPT_MAIL_FROM, "somebody@example.com");

  /* Set recipients. */
  easy_setopt(curl, CURLOPT_MAIL_RCPT, recipients);

  /* send a multi-part mail */
  easy_setopt(curl, CURLOPT_MIMEPOST, mime);

  /* Shorten upload buffer. */
  easy_setopt(curl, CURLOPT_UPLOAD_BUFFERSIZE, 16411L);

  /* get verbose debug output please */
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
  easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, xfer2579);

  easy_setopt(curl, CURLOPT_SERVER_RESPONSE_TIMEOUT, 3L);

  /* Perform the request, result gets the return code */
  result = curl_easy_perform(curl);

test_cleanup:

  /* always cleanup */
  curl_easy_cleanup(curl);

  /* now cleanup the mime structure */
  curl_mime_free(mime);

  /* cleanup the recipients. */
  curl_slist_free_all(recipients);

  curl_global_cleanup();

  curlx_free(testbuf);

  return result;
}
