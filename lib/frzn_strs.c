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

#include "frzn_strs.h"

/* @unittest 3903 */
void Curl_frzn_strs_free(struct Curl_frzn_strs *fstrs)
{
  curlx_free(fstrs);
}

void Curl_frzn_strs_safefree(struct Curl_frzn_strs **pfstrs)
{
  curlx_safefree(*pfstrs);
}

static char *frzn_strs_copy_in(char *cdest,
                               struct Curl_frzn_strs *fstrs, size_t idx,
                               const char *str, size_t slen)
{
  DEBUGASSERT(idx < fstrs->n);
  fstrs->strs[idx].str = cdest;
  fstrs->strs[idx].len = slen;
  if(slen) {
    memcpy(cdest, str, slen);
    cdest += slen;
  }
  *cdest++ = '\0';
  return cdest;
}

/* @unittest 3903 */
struct Curl_frzn_strs *Curl_frzn_strs_from_slist(struct curl_slist *src)
{
  struct curl_slist *l;
  struct Curl_frzn_strs *fstrs = NULL;
  size_t n = 0, i;
  size_t all_str_lens = 0, meta_len;
  char *cdest;

  if(!src)
    return NULL;

  for(l = src; l; l = l->next) {
    size_t slen = (l->data ? strlen(l->data) : 0) + 1; /* incl. 0 byte */
    if((SIZE_MAX - slen) <= all_str_lens)
      return NULL;
    ++n;
    all_str_lens += slen;
  }

  if(n > UINT32_MAX)
    return NULL;
  meta_len = sizeof(*fstrs) + (n ? ((n - 1) * sizeof(struct Curl_str)) : 0);
  if((SIZE_MAX - all_str_lens) <= meta_len)
    return NULL;

  fstrs = curlx_calloc(1, meta_len + all_str_lens);
  if(!fstrs)
    return NULL;

  fstrs->strs = &fstrs->s;
  fstrs->n = n;
  cdest = (char *)fstrs + meta_len;
  for(l = src, i = 0; l && (i < n); l = l->next, ++i) {
    size_t slen = (l->data ? strlen(l->data) : 0);
    cdest = frzn_strs_copy_in(cdest, fstrs, i, l->data, slen);
  }

  return fstrs;
}

static struct Curl_frzn_strs *frzn_strs_dup(struct Curl_frzn_strs *src,
                                            const char *opt_str)
{
  struct Curl_frzn_strs *fstrs;
  size_t n = Curl_frzn_strs_count(src) + (opt_str ? 1 : 0);
  size_t all_str_lens = 0, meta_len;
  size_t i;
  char *cdest;

  if(!n || (n > UINT32_MAX))
    return NULL;

  for(i = 0; src && i < src->n; ++i)
    all_str_lens += src->strs[i].len + 1; /* incl. 0 */

  if(opt_str) {
    size_t olen = strlen(opt_str);
    if((SIZE_MAX - all_str_lens - 1) <= olen)
      return NULL;
    all_str_lens += olen + 1; /* incl. 0 */
  }

  meta_len = sizeof(*fstrs) + (n ? ((n - 1) * sizeof(struct Curl_str)) : 0);
  if((SIZE_MAX - all_str_lens) <= meta_len)
    return NULL;

  fstrs = curlx_calloc(1, meta_len + all_str_lens);
  if(!fstrs)
    return NULL;

  fstrs->strs = &fstrs->s;
  fstrs->n = n;
  cdest = (char *)fstrs + meta_len;
  for(i = 0; src && i < src->n; ++i) {
    cdest = frzn_strs_copy_in(cdest, fstrs, i,
                              src->strs[i].str, src->strs[i].len);
  }
  if(opt_str) {
    frzn_strs_copy_in(cdest, fstrs, n - 1, opt_str, strlen(opt_str));
  }

  return fstrs;
}

/* @unittest 3903 */
struct Curl_frzn_strs *Curl_frzn_strs_dup(struct Curl_frzn_strs *src)
{
  return frzn_strs_dup(src, NULL);
}

struct Curl_frzn_strs *Curl_frzn_strs_add(struct Curl_frzn_strs *src,
                                          const char *str)
{
  return frzn_strs_dup(src, str);
}
