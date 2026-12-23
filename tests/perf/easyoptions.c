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

struct easyopt_item {
  const char *name;
  char *lower;
  CURLoption id;
};

static const char *const easyopt_miss_names[] = {
  "",
  "AAA",
  "ACCEPT_INVALID",
  "CONNECT_INVALID",
  "FTP_UNKNOWN",
  "HTTP_NO_SUCH_OPTION",
  "MAX_UNKNOWN",
  "NO_SUCH_OPT",
  "PROXY_UNKNOWN",
  "RTSP_UNKNOWN",
  "SSL_NO_SUCH_OPT",
  "TCP_UNKNOWN",
  "UR",
  "URLX",
  "WRITE_UNKNOWN",
  "ZZZ"
};

static const CURLoption easyopt_miss_ids[] = {
  (CURLoption)-1,
  (CURLoption)-10002,
  (CURLoption)2,
  (CURLoption)8,
  (CURLoption)30,
  (CURLoption)35,
  (CURLoption)10000,
  (CURLoption)10008,
  (CURLoption)20002,
  (CURLoption)30002,
  (CURLoption)40002,
  (CURLoption)50002,
  CURLOPT_LASTENTRY,
  (CURLoption)(CURLOPT_LASTENTRY + 1),
  (CURLoption)(CURLOPT_LASTENTRY + 10000),
  (CURLoption)999999
};

static void easyopt_report(const char *label, curl_off_t lookups,
                           timediff_t us)
{
  /* 100 times too big for 2 decimal places of ns */
  long long hn = lookups ? (long long)us * 100000 / lookups : 0;
  curl_mprintf("%-8s %" CURL_FORMAT_CURL_OFF_T " lookups, %lld usecs, "
               "%lld.%02lld ns/lookup\n",
               label, lookups, (long long)us,
               hn / 100, hn % 100);
}

static char *easyopt_strdup_lower(const char *src)
{
  size_t len = strlen(src);
  char *dst = curlx_malloc(len + 1);
  size_t i;
  if(!dst)
    return NULL;
  for(i = 0; i < len; i++) {
    char c = src[i];
    dst[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
  }
  dst[len] = '\0';
  return dst;
}

static int test_easyoptions(int argc, const char **argv)
{
  const struct curl_easyoption *o;
  struct easyopt_item *items = NULL;
  size_t nopts = 0;
  size_t i;
  unsigned int seed;
  curl_off_t loops = 10000;
  curl_off_t loop;
  struct curltime start;
  struct curltime end;
  int rc = 0;
  curl_off_t count;

  if(argc > 1) {
    const char *ptr = argv[1];
    curl_off_t num;
    if(!curlx_str_number(&ptr, &num, CURL_OFF_T_MAX) && !*ptr)
      loops = num;
  }

  for(o = curl_easy_option_next(NULL); o; o = curl_easy_option_next(o))
    nopts++;

  if(!nopts) {
    curl_mfprintf(stderr, "no easy options available (disabled at build?)\n");
    return 0;
  }

  items = curlx_calloc(nopts, sizeof(*items));
  if(!items) {
    curl_mfprintf(stderr, "out of memory\n");
    return 1;
  }

  i = 0;
  for(o = curl_easy_option_next(NULL); o; o = curl_easy_option_next(o)) {
    items[i].name = o->name;
    items[i].lower = easyopt_strdup_lower(o->name);
    items[i].id = o->id;
    if(!items[i].lower) {
      curl_mfprintf(stderr, "out of memory\n");
      rc = 1;
      goto out;
    }
    i++;
  }

  /* Deterministic shuffle so branch predictors do not exploit sorted order */
  seed = 0x12345678U;
  for(i = nopts; i > 1; i--) {
    size_t j;
    struct easyopt_item tmp;
    seed = seed * 1664525U + 1013904223U;
    j = seed % i;
    tmp = items[i - 1];
    items[i - 1] = items[j];
    items[j] = tmp;
  }

  /* 1. curl_easy_option_by_name() with uppercase names */
  start = curlx_now();
  for(loop = 0, count = 0; loop < loops; loop++) {
    for(i = 0; i < nopts; i++, count++) {
      o = curl_easy_option_by_name(items[i].name);
      if(!o || o->id != items[i].id) {
        curl_mfprintf(stderr, "by_name lookup failed for %s\n", items[i].name);
        rc = 1;
        goto out;
      }
    }
    for(i = 0; i < nopts; i++, count++) {
      o = curl_easy_option_by_name(items[i].lower);
      if(!o || o->id != items[i].id) {
        curl_mfprintf(stderr, "by_name lookup failed for %s\n",
                      items[i].lower);
        rc = 1;
        goto out;
      }
    }
    for(i = 0; i < CURL_ARRAYSIZE(easyopt_miss_names); i++, count++) {
      if(curl_easy_option_by_name(easyopt_miss_names[i])) {
        curl_mfprintf(stderr, "unexpected by_name match for %s\n",
                      easyopt_miss_names[i]);
        rc = 1;
        goto out;
      }
    }
  }
  end = curlx_now();
  easyopt_report("by_name", count, curlx_timediff_us(end, start));

  /* 4. curl_easy_option_by_id() hits */
  start = curlx_now();
  for(loop = 0, count = 0; loop < loops; loop++) {
    for(i = 0; i < nopts; i++, count++) {
      o = curl_easy_option_by_id(items[i].id);
      if(!o || o->id != items[i].id) {
        curl_mfprintf(stderr, "by_id lookup failed for %d\n",
                      (int)items[i].id);
        rc = 1;
        goto out;
      }
    }
    for(i = 0; i < CURL_ARRAYSIZE(easyopt_miss_ids); i++, count++) {
      if(curl_easy_option_by_id(easyopt_miss_ids[i])) {
        curl_mfprintf(stderr, "unexpected by_id match for %d\n",
                      (int)easyopt_miss_ids[i]);
        rc = 1;
        goto out;
      }
    }
  }
  end = curlx_now();
  easyopt_report("by_id", count, curlx_timediff_us(end, start));

out:
  for(i = 0; i < nopts; i++)
    curlx_free(items[i].lower);
  curlx_free(items);
  return rc;
}
