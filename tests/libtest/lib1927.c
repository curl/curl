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

/* overwrite the cookie file with the contents of another file */
static bool t1927_replace(const char *src, const char *dst)
{
  char buf[1024];
  size_t n;
  bool ok = FALSE;
  FILE *in = curlx_fopen(src, "rb");
  FILE *out = in ? curlx_fopen(dst, "wb") : NULL;
  if(out) {
    ok = TRUE;
    do {
      n = fread(buf, 1, sizeof(buf), in);
      if(ferror(in) || (fwrite(buf, 1, n, out) != n))
        ok = FALSE;
    } while(ok && !feof(in));
    curlx_fclose(out);
  }
  if(in)
    curlx_fclose(in);
  return ok;
}

static CURLcode test_lib1927(const char *URL)
{
  CURLcode result = CURLE_OK;
  CURL *curl = NULL;
  CURLSH *share = NULL;

  global_init(CURL_GLOBAL_ALL);

  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_COOKIEFILE, libtest_arg2);
  if((testnum == 1951) || (testnum == 1952) || (testnum == 1954) ||
     (testnum == 1962)) {
    share = curl_share_init();
    if(!share) {
      result = TEST_ERR_MAJOR_BAD;
      goto test_cleanup;
    }
    curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE);
    easy_setopt(curl, CURLOPT_SHARE, share);
  }
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* 1927: the file was read by the first transfer, the next one must not
     read it again. 1930: the file did not exist for the first transfer, so
     the next one must read it. 1950: the file is set again, so the next
     one must read it. 1951: same, but set while the shared jar that already
     read the file is detached. 1952: a new handle using that shared jar must
     not read the file again. 1953: set again after a reset, must be
     read. 1954: same, with a shared jar. 1962: set again after a NULL, before
     the shared jar is attached again, must be read */
  if(!t1927_replace(libtest_arg3, libtest_arg2)) {
    result = TEST_ERR_FOPEN;
    goto test_cleanup;
  }
  if(testnum == 1950)
    easy_setopt(curl, CURLOPT_COOKIEFILE, libtest_arg2);
  else if(testnum == 1951) {
    easy_setopt(curl, CURLOPT_SHARE, NULL);
    easy_setopt(curl, CURLOPT_COOKIEFILE, libtest_arg2);
    easy_setopt(curl, CURLOPT_SHARE, share);
  }
  else if(testnum == 1952) {
    curl_easy_cleanup(curl);
    curl = NULL;
    easy_init(curl);
    easy_setopt(curl, CURLOPT_URL, URL);
    easy_setopt(curl, CURLOPT_SHARE, share);
    easy_setopt(curl, CURLOPT_COOKIEFILE, libtest_arg2);
  }
  else if((testnum == 1953) || (testnum == 1954)) {
    curl_easy_reset(curl);
    easy_setopt(curl, CURLOPT_URL, URL);
    easy_setopt(curl, CURLOPT_COOKIEFILE, libtest_arg2);
  }
  else if(testnum == 1962) {
    easy_setopt(curl, CURLOPT_COOKIEFILE, NULL);
    easy_setopt(curl, CURLOPT_COOKIEFILE, libtest_arg2);
    easy_setopt(curl, CURLOPT_SHARE, share);
  }
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* but an explicit RELOAD does */
  easy_setopt(curl, CURLOPT_COOKIELIST, "RELOAD");
  result = curl_easy_perform(curl);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_share_cleanup(share);
  curl_global_cleanup();

  return result;
}
