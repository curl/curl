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

static CURLcode test_lib1918(const char *URL)
{
  const struct curl_easyoption *o;
  (void)URL;

  curl_global_init(CURL_GLOBAL_ALL);

  for(o = curl_easy_option_next(NULL); o; o = curl_easy_option_next(o)) {
    const struct curl_easyoption *ename =
      curl_easy_option_by_name(o->name);
    const struct curl_easyoption *eid =
      curl_easy_option_by_id(o->id);
    char lower[128];
    size_t i;

    for(i = 0; o->name[i] && i < sizeof(lower) - 1; i++) {
      char c = o->name[i];
      lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
    }
    lower[i] = '\0';

    if(!ename || ename->id != o->id) {
      curl_mprintf("name lookup %s failed\n", o->name);
    }
    else if(curl_easy_option_by_name(lower) != ename) {
      curl_mprintf("lowercase name lookup %s failed\n", lower);
    }
    else if(!eid || eid->id != o->id || (eid->flags & CURLOT_FLAG_ALIAS) ||
            (!(o->flags & CURLOT_FLAG_ALIAS) && eid != o)) {
      curl_mprintf("ID lookup %d does not match %d\n",
                   (int)ename->id, (int)o->id);
    }
  }
  if(curl_easy_option_by_name(NULL) ||
     curl_easy_option_by_name("") ||
     curl_easy_option_by_name("AAA") ||
     curl_easy_option_by_name("ZZZ") ||
     curl_easy_option_by_name("UR") ||
     curl_easy_option_by_name("URLX") ||
     curl_easy_option_by_name("ACCEPT_INVALID")) {
    curl_mprintf("unexpected name lookup match\n");
  }
  /* NOLINTBEGIN(clang-analyzer-optin.core.EnumCastOutOfRange) */
  if(curl_easy_option_by_id((CURLoption)0) ||
     curl_easy_option_by_id((CURLoption)-1) ||
     curl_easy_option_by_id((CURLoption)-10002) ||
     curl_easy_option_by_id((CURLoption)2) ||
     curl_easy_option_by_id((CURLoption)20002) ||
     curl_easy_option_by_id((CURLoption)50002) ||
     curl_easy_option_by_id((CURLoption)8) ||
     curl_easy_option_by_id((CURLoption)10008) ||
     curl_easy_option_by_id((CURLoption)10000) ||
     curl_easy_option_by_id(CURLOPT_LASTENTRY) ||
     curl_easy_option_by_id((CURLoption)(CURLOPT_LASTENTRY + 10000)) ||
     curl_easy_option_by_id((CURLoption)999999)) {
    curl_mprintf("unexpected ID lookup match\n");
  }
  /* NOLINTEND(clang-analyzer-optin.core.EnumCastOutOfRange) */
  curl_global_cleanup();
  return CURLE_OK;
}
