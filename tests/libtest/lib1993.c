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

struct t1993_body {
  const char *data;
  size_t len;
  size_t pos;
};

static size_t t1993_read_cb(char *ptr, size_t size, size_t nitems, void *userp)
{
  struct t1993_body *body = userp;
  size_t n = body->len - body->pos;

  if(n > size * nitems)
    n = size * nitems;
  if(n) {
    memcpy(ptr, body->data + body->pos, n);
    body->pos += n;
  }
  return n;
}

static int t1993_seek_cb(void *userp, curl_off_t offset, int origin)
{
  struct t1993_body *body = userp;

  if(origin != SEEK_SET || offset < 0 || (size_t)offset > body->len)
    return CURL_SEEKFUNC_FAIL;
  body->pos = (size_t)offset;
  return CURL_SEEKFUNC_OK;
}

static curlioerr t1993_ioctl_cb(CURL *curl, int cmd, void *userp)
{
  struct t1993_body *body = userp;

  (void)curl;
  if(cmd != CURLIOCMD_RESTARTREAD)
    return CURLIOE_UNKNOWNCMD;
  body->pos = 0;
  return CURLIOE_OK;
}

static CURLcode test_lib1993(const char *URL)
{
  static const char payload[] = "the payload to sign\n";
  struct t1993_body body = { payload, sizeof(payload) - 1, 0 };
  CURL *curl = NULL;
  CURLcode result = TEST_ERR_MAJOR_BAD;
  struct curl_slist *connect_to = NULL;
  FILE *upload;

  if(!libtest_arg2 || !libtest_arg3) {
    curl_mfprintf(stderr, "Usage: <url> <connect-to> <file-to-upload>\n");
    return TEST_ERR_USAGE;
  }

  upload = curlx_fopen(libtest_arg3, "rb");
  if(!upload) {
    curl_mfprintf(stderr, "Error opening file '%s'\n", libtest_arg3);
    return TEST_ERR_MAJOR_BAD;
  }

  if(curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) {
    curl_mfprintf(stderr, "curl_global_init() failed\n");
    curlx_fclose(upload);
    return TEST_ERR_MAJOR_BAD;
  }

  curl = curl_easy_init();
  if(!curl) {
    curl_mfprintf(stderr, "curl_easy_init() failed\n");
    goto test_cleanup;
  }

  connect_to = curl_slist_append(connect_to, libtest_arg2);
  if(!connect_to)
    goto test_cleanup;

  easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t)body.len);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  easy_setopt(curl, CURLOPT_AWS_SIGV4, "aws:amz:us-east-1:execute-api");
  easy_setopt(curl, CURLOPT_USERPWD, "xxx:yyy");
  easy_setopt(curl, CURLOPT_HEADER, 0L);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_CONNECT_TO, connect_to);

  /* a body that can be read twice gets its hash signed */
  easy_setopt(curl, CURLOPT_READFUNCTION, t1993_read_cb);
  easy_setopt(curl, CURLOPT_READDATA, &body);
  easy_setopt(curl, CURLOPT_SEEKFUNCTION, t1993_seek_cb);
  easy_setopt(curl, CURLOPT_SEEKDATA, &body);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* without a seek callback, the body is sent with an empty payload signed */
  body.pos = 0;
  easy_setopt(curl, CURLOPT_SEEKFUNCTION, NULL);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* the deprecated ioctl callback can rewind as well */
  body.pos = 0;
  easy_setopt(curl, CURLOPT_IOCTLFUNCTION, t1993_ioctl_cb);
  easy_setopt(curl, CURLOPT_IOCTLDATA, &body);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;
  easy_setopt(curl, CURLOPT_IOCTLFUNCTION, NULL);

  /* a file read by libcurl itself can be read twice */
  easy_setopt(curl, CURLOPT_READFUNCTION, NULL);
  easy_setopt(curl, CURLOPT_READDATA, upload);
  result = curl_easy_perform(curl);

test_cleanup:

  curl_slist_free_all(connect_to);
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  curlx_fclose(upload);

  return result;
}
