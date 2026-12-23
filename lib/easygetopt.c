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
#include "curl_setup.h"

#include "easyoptions.h"

#ifndef CURL_DISABLE_GETOPTIONS

#include "strcase.h"

static int opt_name_cmp(const void *p1, const void *p2)
{
  const char *n1 = p1;
  const struct curl_easyoption *o2 = p2;
  const char *n2 = o2->name;

  while(*n1 && *n2) {
    unsigned char c1 = (unsigned char)Curl_raw_toupper(*n1++);
    unsigned char c2 = (unsigned char)Curl_raw_toupper(*n2++);
    if(c1 != c2)
      return (int)c1 - (int)c2;
  }
  return (int)(unsigned char)*n1 - (int)(unsigned char)*n2;
}

const struct curl_easyoption *curl_easy_option_by_name(const char *name)
{
  DEBUGASSERT(!Curl_easyopts_check());
  if(!name)
    return NULL;
  return bsearch(name, Curl_easyopts, Curl_easyopts_count,
                 sizeof(Curl_easyopts[0]), opt_name_cmp);
}

const struct curl_easyoption *curl_easy_option_by_id(CURLoption id)
{
  DEBUGASSERT(id);
  DEBUGASSERT(!Curl_easyopts_check());
  if(id) {
    const struct curl_easyoption *o = &Curl_easyopts[0];
    do {
      if((o->id == id) && !(o->flags & CURLOT_FLAG_ALIAS))
        /* do not match alias options */
        return o;
      o++;
    } while(o->name);
  }
  return NULL;
}

/* Iterates over available options */
const struct curl_easyoption *curl_easy_option_next(
  const struct curl_easyoption *prev)
{
  if(prev && prev->name) {
    prev++;
    if(prev->name)
      return prev;
  }
  else if(!prev)
    return &Curl_easyopts[0];
  return NULL;
}

#else
const struct curl_easyoption *curl_easy_option_by_name(const char *name)
{
  (void)name;
  return NULL;
}

const struct curl_easyoption *curl_easy_option_by_id(CURLoption id)
{
  (void)id;
  return NULL;
}

const struct curl_easyoption *curl_easy_option_next(
  const struct curl_easyoption *prev)
{
  (void)prev;
  return NULL;
}
#endif
