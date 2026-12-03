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

static const char t1576_data[] = "request indicates that the client, "
                                 "which made";
static const size_t t1576_datalen = CURL_CSTRLEN(t1576_data);

struct t1576_upload {
  CURL *easy;
  long sent_at_rewind;
  bool checked_method;
};

static size_t t1576_header_cb(char *ptr, size_t size, size_t nmemb,
                              void *userp)
{
  size_t len = size * nmemb;
  if(len >= 9 && !memcmp(ptr, "Location:", 9) &&
     curl_easy_setopt(userp, CURLOPT_CUSTOMREQUEST, "BAR"))
    return CURL_WRITEFUNC_ERROR;
  return len;
}

static size_t t1576_read_cb(char *ptr, size_t size, size_t nmemb, void *stream)
{
  struct t1576_upload *upload = stream;
  size_t amount = nmemb * size; /* Total bytes curl wants */
  if(amount < t1576_datalen) {
    return t1576_datalen;
  }
  if(upload->sent_at_rewind) {
    long sent;
    char *method = NULL;
    if(curl_easy_getinfo(upload->easy, CURLINFO_REQUEST_SIZE, &sent))
      return CURL_READFUNC_ABORT;
    /* Until bytes of the redirected request are sent, the first request's
       custom method is still the effective method. */
    if(sent == upload->sent_at_rewind) {
      if(curl_easy_getinfo(upload->easy, CURLINFO_EFFECTIVE_METHOD, &method) ||
         !method || strcmp(method, "CURL")) {
        curl_mfprintf(stderr, "Expected CURL before redirected request\n");
        return CURL_READFUNC_ABORT;
      }
      upload->checked_method = TRUE;
    }
  }
  memcpy(ptr, t1576_data, t1576_datalen);
  return t1576_datalen;
}

static int t1576_seek_callback(void *ptr, curl_off_t offset, int origin)
{
  struct t1576_upload *upload = ptr;
  (void)offset;
  if(origin != SEEK_SET ||
     curl_easy_getinfo(upload->easy, CURLINFO_REQUEST_SIZE,
                       &upload->sent_at_rewind))
    return CURL_SEEKFUNC_FAIL;
  return CURL_SEEKFUNC_OK;
}

static CURLcode test_lib1576(const char *URL)
{
  CURLcode result;
  CURL *curl;
  struct t1576_upload upload = { NULL, 0, FALSE };
  struct curl_slist *pHeaderList = NULL;

  if(curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) {
    curl_mfprintf(stderr, "curl_global_init() failed\n");
    return TEST_ERR_MAJOR_BAD;
  }

  curl = curl_easy_init();
  if(!curl) {
    curl_mfprintf(stderr, "curl_easy_init() failed\n");
    curl_global_cleanup();
    return TEST_ERR_MAJOR_BAD;
  }

  easy_setopt(curl, CURLOPT_HEADER, 1L);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  easy_setopt(curl, CURLOPT_READFUNCTION, t1576_read_cb);
  upload.easy = curl;
  easy_setopt(curl, CURLOPT_READDATA, &upload);
  easy_setopt(curl, CURLOPT_SEEKFUNCTION, t1576_seek_callback);
  easy_setopt(curl, CURLOPT_SEEKDATA, &upload);
  easy_setopt(curl, CURLOPT_INFILESIZE, (long)t1576_datalen);

  easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "CURL");
  if(testnum == 2928) {
    easy_setopt(curl, CURLOPT_HEADERFUNCTION, t1576_header_cb);
    easy_setopt(curl, CURLOPT_HEADERDATA, curl);
  }
  if(testnum == 1578 || testnum == 1580) {
    easy_setopt(curl, CURLOPT_FOLLOWLOCATION, CURLFOLLOW_FIRSTONLY);
  }
  else {
    easy_setopt(curl, CURLOPT_FOLLOWLOCATION, CURLFOLLOW_OBEYCODE);
  }
  /* Remove "Expect: 100-continue" */
  pHeaderList = curl_slist_append(pHeaderList, "Expect:");

  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, pHeaderList);
  result = curl_easy_perform(curl);
  if(!result && testnum == 2928) {
    char *method = NULL;
    result = curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_METHOD, &method);
    if(!result &&
       (!upload.checked_method || !method || strcmp(method, "BAR"))) {
      curl_mfprintf(stderr, "Before send checked: %d, final method: %s\n",
                    (int)upload.checked_method, method ? method : "(null)");
      result = TEST_ERR_FAILURE;
    }
  }

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  curl_slist_free_all(pHeaderList);

  return result;
}
