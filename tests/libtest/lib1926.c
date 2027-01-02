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

/* provide a single entry every time libcurl loads the HSTS cache */
static CURLSTScode t1926_hstsread(CURL *curl, struct curl_hstsentry *e,
                                  void *userp)
{
  int *given = userp;
  (void)curl;
  if(*given) {
    *given = 0;
    return CURLSTS_DONE;
  }
  curl_msnprintf(e->name, e->namelen, "%s", "hsts.example");
  e->expire[0] = 0; /* forever */
  *given = 1;
  return CURLSTS_OK;
}

static CURLcode test_lib1926(const char *URL)
{
  CURLcode result = CURLE_OK;
  CURLcode rc;
  CURLSH *share = NULL;
  CURLSH *share_nohsts = NULL;
  CURLSH *share_fresh = NULL;
  CURL *curl = NULL;
  CURL *dup = NULL;
  const char *effective = NULL;
  int given = 0;

  global_init(CURL_GLOBAL_ALL);

  share = curl_share_init();
  share_nohsts = curl_share_init();
  if(!share || !share_nohsts) {
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_HSTS);
  curl_share_setopt(share_nohsts, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);

  easy_init(curl);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_PROXY, libtest_arg2);
  /* HTTPS is not allowed: as long as HSTS upgrades the URL, the transfer
     fails with CURLE_UNSUPPORTED_PROTOCOL before anything is sent */
  easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http");
  easy_setopt(curl, CURLOPT_HSTS_CTRL, CURLHSTS_ENABLE);
  easy_setopt(curl, CURLOPT_HSTSREADFUNCTION, t1926_hstsread);
  easy_setopt(curl, CURLOPT_HSTSREADDATA, &given);

  rc = curl_easy_perform(curl);
  curl_mprintf("no share: %d\n", (int)rc);

  /* use the shared HSTS cache, then stop using the share */
  easy_setopt(curl, CURLOPT_SHARE, share);
  easy_setopt(curl, CURLOPT_SHARE, NULL);
  given = 0;
  rc = curl_easy_perform(curl);
  curl_mprintf("share unset: %d\n", (int)rc);

  /* use the shared HSTS cache, then switch to a share without HSTS */
  easy_setopt(curl, CURLOPT_SHARE, share);
  easy_setopt(curl, CURLOPT_SHARE, share_nohsts);
  rc = curl_easy_perform(curl);
  curl_mprintf("share without HSTS: %d\n", (int)rc);

  /* use the shared HSTS cache, then try switching to an invalid share:
     the error must not leave HSTS disabled */
  easy_setopt(curl, CURLOPT_SHARE, share);
  rc = curl_easy_setopt(curl, CURLOPT_SHARE, (CURLSH *)curl);
  curl_mprintf("invalid share setopt: %d\n", (int)rc);
  given = 0;
  rc = curl_easy_perform(curl);
  curl_mprintf("invalid share perform: %d\n", (int)rc);

  /* curl_easy_reset() must preserve the private HSTS cache */
  curl_easy_reset(curl);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_PROXY, libtest_arg2);
  easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http");
  rc = curl_easy_perform(curl);
  curl_mprintf("after reset: %d\n", (int)rc);

  curl_easy_cleanup(curl);
  curl = NULL;

  /* CURLHSTS_READONLYFILE must stay effective while attached to an HSTS
     share (whether set before or after CURLOPT_SHARE) and must not leak onto
     the shared cache for other handles */
  easy_init(curl);
  easy_setopt(curl, CURLOPT_HSTS, libtest_arg4);
  easy_setopt(curl, CURLOPT_HSTS_CTRL,
              CURLHSTS_ENABLE | CURLHSTS_READONLYFILE);
  easy_setopt(curl, CURLOPT_SHARE, share);
  curl_easy_cleanup(curl);
  curl = NULL;

  easy_init(curl);
  easy_setopt(curl, CURLOPT_HSTS, libtest_arg4);
  easy_setopt(curl, CURLOPT_SHARE, share);
  easy_setopt(curl, CURLOPT_HSTS_CTRL,
              CURLHSTS_ENABLE | CURLHSTS_READONLYFILE);
  curl_easy_cleanup(curl);
  curl = NULL;

  /* CURLOPT_HSTS with NULL clears the file list and save filename, yet
     keeps HSTS enabled across attaching and dropping an HSTS share */
  easy_init(curl);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_PROXY, libtest_arg2);
  easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http");
  easy_setopt(curl, CURLOPT_HSTS, libtest_arg5);
  easy_setopt(curl, CURLOPT_HSTS, NULL);
  easy_setopt(curl, CURLOPT_HSTSREADFUNCTION, t1926_hstsread);
  easy_setopt(curl, CURLOPT_HSTSREADDATA, &given);
  easy_setopt(curl, CURLOPT_SHARE, share);
  easy_setopt(curl, CURLOPT_SHARE, NULL);
  given = 0;
  rc = curl_easy_perform(curl);
  curl_mprintf("HSTS NULL, share unset: %d\n", (int)rc);

  curl_easy_cleanup(curl);
  curl = NULL;

  /* the same for a handle that has HSTS enabled by its HSTS file */
  easy_init(curl);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_PROXY, libtest_arg2);
  easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http");
  easy_setopt(curl, CURLOPT_HSTS, libtest_arg3);

  /* Joining an empty share discards the duplicate's private cache.
     The duplicate must still load the file at transfer start. */
  dup = curl_easy_duphandle(curl);
  share_fresh = curl_share_init();
  if(!dup || !share_fresh ||
     curl_share_setopt(share_fresh, CURLSHOPT_SHARE, CURL_LOCK_DATA_HSTS)) {
    result = TEST_ERR_MAJOR_BAD;
    goto test_cleanup;
  }
  /* Only the original handle should write the file on cleanup. */
  easy_setopt(dup, CURLOPT_HSTS_CTRL, CURLHSTS_ENABLE | CURLHSTS_READONLYFILE);
  easy_setopt(dup, CURLOPT_SHARE, share_fresh);
  rc = curl_easy_perform(dup);
  result = curl_easy_getinfo(dup, CURLINFO_EFFECTIVE_URL, &effective);
  if(result)
    goto test_cleanup;
  curl_mprintf("HSTS file, duplicate with share: %d %s\n", (int)rc, effective);

  easy_setopt(curl, CURLOPT_SHARE, share);
  easy_setopt(curl, CURLOPT_SHARE, NULL);
  rc = curl_easy_perform(curl);
  curl_mprintf("HSTS file, share unset: %d\n", (int)rc);

  /* stop using the share right before the cleanup, which saves the cache:
     the file must keep its entry */
  easy_setopt(curl, CURLOPT_SHARE, share);
  easy_setopt(curl, CURLOPT_SHARE, NULL);

test_cleanup:
  curl_easy_cleanup(curl);
  curl_easy_cleanup(dup);
  curl_share_cleanup(share);
  curl_share_cleanup(share_nohsts);
  curl_share_cleanup(share_fresh);
  curl_global_cleanup();
  return result;
}
