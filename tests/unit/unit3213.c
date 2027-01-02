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
#include "unitcheck.h"
#include "urldata.h"
#include "uint-bset.h"
#include "uint-spbset.h"
#include "curl_trc.h"

static void check_spbset(const char *name, const uint32_t *s, size_t slen)
{
  struct uint32_spbset bset;
  size_t i, j;
  uint32_t c, n;

  curl_mfprintf(stderr, "test %s, %zu numbers\n", name, slen);

  Curl_uint32_spbset_init(&bset);

  uint32_spbset_clear(&bset);
  c = Curl_uint32_spbset_count(&bset);
  fail_unless(c == 0, "set count is not 0");

  for(i = 0; i < slen; ++i) { /* add all */
    fail_unless(Curl_uint32_spbset_add(&bset, s[i]), "failed to add");
    for(j = i + 1; j < slen; ++j)
      fail_unless(!Curl_uint32_spbset_contains(&bset, s[j]),
                  "unexpectedly found");
  }

  for(i = 0; i < slen; ++i) { /* all present */
    fail_unless(Curl_uint32_spbset_contains(&bset, s[i]),
                "failed presence check");
  }

  /* iterator over all numbers */
  fail_unless(Curl_uint32_spbset_first(&bset, &n), "first failed");
  fail_unless(n == s[0], "first not correct number");
  for(i = 1; i < slen; ++i) {
    fail_unless(Curl_uint32_spbset_next(&bset, n, &n), "next failed");
    if(n != s[i]) {
      curl_mfprintf(stderr, "expected next to be %u, not %u\n", s[i], n);
      fail_unless(n == s[i], "next not correct number");
    }
  }

  for(i = 0; i < slen; i += 2) { /* remove every 2nd */
    Curl_uint32_spbset_remove(&bset, s[i]);
    fail_unless(!Curl_uint32_spbset_contains(&bset, s[i]),
                "unexpectedly found");
  }
  for(i = 1; i < slen; i += 2) { /* others still there */
    fail_unless(Curl_uint32_spbset_contains(&bset, s[i]), "unexpectedly gone");
  }
  /* The count is half */
  c = Curl_uint32_spbset_count(&bset);
  fail_unless(c == slen / 2, "set count is wrong");

  uint32_spbset_clear(&bset);
  c = Curl_uint32_spbset_count(&bset);
  fail_unless(c == 0, "set count is not 0");
  for(i = 0; i < slen; i++) { /* none present any longer */
    fail_unless(!Curl_uint32_spbset_contains(&bset, s[i]),
                "unexpectedly there");
  }

  for(i = 0; i < slen; ++i) { /* add all again */
    fail_unless(Curl_uint32_spbset_add(&bset, s[i]), "failed to add");
  }

  Curl_uint32_spbset_destroy(&bset);
}

/* `s` are the numbers added to the sparse bitset, `o` the ones added to a
 * bitset with capacity `omax`. `both` are the numbers found in both. */
static void check_common(const char *name,
                         const uint32_t *s, size_t slen,
                         const uint32_t *o, size_t olen, uint32_t omax,
                         const uint32_t *both, size_t bothlen)
{
  struct uint32_spbset bset;
  struct uint32_bset other;
  size_t i;
  uint32_t n;
  int pass;
  bool found;

  curl_mfprintf(stderr, "test common %s, %zu numbers\n", name, bothlen);

  Curl_uint32_spbset_init(&bset);
  Curl_uint32_bset_init(&other);

  /* `other` has no capacity yet */
  for(i = 0; i < slen; ++i)
    fail_unless(Curl_uint32_spbset_add(&bset, s[i]), "failed to add");
  fail_unless(!Curl_uint32_spbset_first_common(&bset, &other, &n),
              "unexpectedly found in empty");

  fail_unless(!Curl_uint32_bset_resize(&other, omax), "failed to resize");
  for(i = 0; i < olen; ++i)
    fail_unless(Curl_uint32_bset_add(&other, o[i]), "failed to add to other");

  /* iterate twice, the second time removing the numbers from `other` */
  for(pass = 0; pass < 2; ++pass) {
    found = Curl_uint32_spbset_first_common(&bset, &other, &n);
    for(i = 0; i < bothlen; ++i) {
      fail_unless(found, "common number not found");
      if(n != both[i]) {
        curl_mfprintf(stderr, "expected common to be %u, not %u\n",
                      both[i], n);
        fail_unless(n == both[i], "common not correct number");
      }
      if(pass)
        Curl_uint32_bset_remove(&other, n);
      found = Curl_uint32_spbset_next_common(&bset, &other, n, &n);
    }
    fail_unless(!found, "found more than expected");
  }

  fail_unless(!Curl_uint32_spbset_first_common(&bset, &other, &n),
              "unexpectedly found");

  Curl_uint32_bset_destroy(&other);
  Curl_uint32_spbset_destroy(&bset);
}

static CURLcode test_unit3213(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE

  static const uint32_t s1[] = {
    /* spread numbers, some at slot edges */
    0, 1, 4, 17, 63, 64, 65, 66, 90, 99,
  };
  static const uint32_t s2[] = {
    /* set with all bits in slot1 set */
    64, 65, 66, 67, 68, 69, 70, 71,
    72, 73, 74, 75, 76, 77, 78, 79,
    80, 81, 82, 83, 84, 85, 86, 87,
    88, 89, 90, 91, 92, 93, 94, 95,
    96, 97, 98, 99, 100, 101, 102, 103,
    104, 105, 106, 107, 108, 109, 110, 111,
    112, 113, 114, 115, 116, 117, 118, 119,
    120, 121, 122, 123, 124, 125, 126, 127,
  };
  static const uint32_t s3[] = {
    /* very spread numbers */
    2232, 5167, 8204, 8526, 8641, 10056, 10140, 10611,
    10998, 11626, 13735, 15539, 17947, 24295, 27833, 30318,
  };
  static const uint32_t o3[] = {
    1, 2231, 2232, 2233, 5166, 8204, 8527, 8641, 10055, 10056, 10111,
  };
  static const uint32_t c12[] = { 64, 65, 66, 90, 99 }; /* in s1 and s2 */
  static const uint32_t c3[] = { 2232, 8204, 8641, 10056 }; /* in s3 and o3 */

  check_spbset("s1", s1, CURL_ARRAYSIZE(s1));
  check_spbset("s2", s2, CURL_ARRAYSIZE(s2));
  check_spbset("s3", s3, CURL_ARRAYSIZE(s3));

  check_common("s1+s2", s1, CURL_ARRAYSIZE(s1), s2, CURL_ARRAYSIZE(s2), 128,
               c12, CURL_ARRAYSIZE(c12));
  check_common("s2+s1", s2, CURL_ARRAYSIZE(s2), s1, CURL_ARRAYSIZE(s1), 128,
               c12, CURL_ARRAYSIZE(c12));
  check_common("s2+s2", s2, CURL_ARRAYSIZE(s2), s2, CURL_ARRAYSIZE(s2), 128,
               s2, CURL_ARRAYSIZE(s2));
  /* the sparse bitset has numbers beyond the capacity of the other */
  check_common("s3+o3", s3, CURL_ARRAYSIZE(s3), o3, CURL_ARRAYSIZE(o3), 10112,
               c3, CURL_ARRAYSIZE(c3));
  check_common("s1+s3", s1, CURL_ARRAYSIZE(s1), s3, CURL_ARRAYSIZE(s3), 30400,
               NULL, 0);

  UNITTEST_END_SIMPLE
}
