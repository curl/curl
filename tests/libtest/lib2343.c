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

struct t2343_upload {
  CURL *easy;
  size_t offset;
  size_t downloaded;
  unsigned int reads;
  curl_off_t acknowledged_at_eof;
  bool eof;
};

static size_t t2343_read(char *buf, size_t size, size_t nmemb, void *userdata)
{
  struct t2343_upload *upload = userdata;
  size_t n = size * nmemb;
  size_t i;

  upload->reads++;
  if(upload->offset == 16384) {
    if(curl_easy_getinfo(upload->easy, CURLINFO_SIZE_UPLOAD_T,
                         &upload->acknowledged_at_eof)) {
      curl_mfprintf(stderr, "Cannot read upload progress at EOF\n");
      return CURL_READFUNC_ABORT;
    }
    upload->eof = TRUE;
    return 0;
  }
  if(n > 16384 - upload->offset)
    n = 16384 - upload->offset;
  for(i = 0; i < n; i++)
    buf[i] = (char)('A' + (upload->offset + i) % 26);
  upload->offset += n;
  return n;
}

static size_t t2343_write(char *buf, size_t size, size_t nmemb, void *userdata)
{
  struct t2343_upload *upload = userdata;
  size_t n = size * nmemb;
  size_t i;

  if(n > 16384 - upload->downloaded)
    return CURL_WRITEFUNC_ERROR;
  for(i = 0; i < n; i++) {
    if(buf[i] != (char)('A' + (upload->downloaded + i) % 26))
      return CURL_WRITEFUNC_ERROR;
  }
  upload->downloaded += n;
  return n;
}

/* URL, username, private key, public key. */
static CURLcode test_lib2343(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  CURLcode transfer;
  struct t2343_upload upload;
  curl_off_t uploaded = 0;

  if(!libtest_arg2 || !libtest_arg3 || !libtest_arg4) {
    curl_mfprintf(stderr, "Expected URL, user and private/public keys\n");
    return TEST_ERR_USAGE;
  }
  memset(&upload, 0, sizeof(upload));

  global_init(CURL_GLOBAL_ALL);
  easy_init(curl);
  upload.easy = curl;
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_USERNAME, libtest_arg2);
  easy_setopt(curl, CURLOPT_SSH_PRIVATE_KEYFILE, libtest_arg3);
  easy_setopt(curl, CURLOPT_SSH_PUBLIC_KEYFILE, libtest_arg4);
  easy_setopt(curl, CURLOPT_SSH_AUTH_TYPES, (long)CURLSSH_AUTH_PUBLICKEY);
  easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
  easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
  easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t)-1);
  /* A full buffer prevents EOF read-ahead before the WRITE is acknowledged. */
  easy_setopt(curl, CURLOPT_UPLOAD_BUFFERSIZE, 16384L);
  easy_setopt(curl, CURLOPT_READFUNCTION, t2343_read);
  easy_setopt(curl, CURLOPT_READDATA, &upload);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);
  easy_setopt(curl, CURLOPT_TIMEOUT, 30L);

  transfer = curl_easy_perform(curl);
  result = curl_easy_getinfo(curl, CURLINFO_SIZE_UPLOAD_T, &uploaded);
  if(result) {
    curl_mfprintf(stderr, "Cannot read final upload progress: %d\n",
                   (int)result);
    goto test_cleanup;
  }
  curl_mprintf("Result: %d (%s)\n",
               (int)transfer, curl_easy_strerror(transfer));
  curl_mprintf("Uploaded: %" CURL_FORMAT_CURL_OFF_T "\n", uploaded);
  curl_mprintf("Read calls: %u\nEOF: %d\n", upload.reads, upload.eof);
  curl_mprintf("Acknowledged at EOF: %" CURL_FORMAT_CURL_OFF_T "\n",
               upload.acknowledged_at_eof);
  if(uploaded != 16384 || !upload.eof || upload.reads != 2 ||
     upload.acknowledged_at_eof != uploaded) {
    curl_mfprintf(stderr, "Upload/EOF sequencing check failed\n");
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  /* Verify the remote file even if EOF failed after the last WRITE. */
  easy_setopt(curl, CURLOPT_UPLOAD, 0L);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, t2343_write);
  easy_setopt(curl, CURLOPT_WRITEDATA, &upload);
  result = curl_easy_perform(curl);
  if(result || upload.downloaded != 16384) {
    curl_mfprintf(stderr, "Remote file verification failed: %d, %zu bytes\n",
                   (int)result, upload.downloaded);
    result = TEST_ERR_FAILURE;
  }
  else {
    curl_mprintf("Remote file matches: %zu bytes\n", upload.downloaded);
    result = transfer;
  }

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();
  return result;
}
