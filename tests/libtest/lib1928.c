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

/* overwrite the HSTS file with the contents of another file */
static bool t1928_replace(const char *src, const char *dst)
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

static CURLcode test_lib1928(const char *URL)
{
  CURLcode result = CURLE_OK;
  CURL *curl = NULL;

  global_init(CURL_GLOBAL_ALL);

  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_HSTS, libtest_arg2);
  result = curl_easy_perform(curl);
  if(result)
    goto test_cleanup;

  /* 1928: the file was read by the first transfer and must not be read
     again, so the entry added here is not in the cache saved on cleanup.
     1929: the file did not exist for the first transfer, so the second
     one must read it.
     1932: the file is set again, so the second transfer must read it */
  if(!t1928_replace(libtest_arg3, libtest_arg2)) {
    result = TEST_ERR_FOPEN;
    goto test_cleanup;
  }
  if(testnum == 1932) {
    easy_setopt(curl, CURLOPT_HSTS, NULL);
    easy_setopt(curl, CURLOPT_HSTS, libtest_arg2);
  }
  result = curl_easy_perform(curl);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
