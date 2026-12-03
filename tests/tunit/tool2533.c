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
#include "tool_split.h"

static CURLcode test_tool2533(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE

  struct crcase {
    const char *in;
    int ok;
    curl_off_t first;
    curl_off_t last;
    curl_off_t complete;
  };
  static const struct crcase cases[] = {
    { "bytes 0-499/1234", 1, 0, 499, 1234 },
    { "bytes 21010-47021/47022", 1, 21010, 47021, 47022 },
    { "BYTES 1-2/3", 1, 1, 2, 3 },
    { "bytes  5-9/10", 1, 5, 9, 10 },
    { "bytes 5-9/10 ", 1, 5, 9, 10 },
    { "bytes 9223372036854775805-9223372036854775805/9223372036854775806",
      1, (CURL_OFF_T_MAX - 2),
      (CURL_OFF_T_MAX - 2), (CURL_OFF_T_MAX - 1) },
    { "bytes 0-0/1", 1, 0, 0, 1 },
    { "bytes 5-9/*", 0, 0, 0, 0 },          /* unknown complete length */
    { "bytes */47022", 0, 0, 0, 0 },        /* unsatisfied range */
    { "bytes 9-5/10", 0, 0, 0, 0 },         /* last before first */
    { "bytes 5-10/10", 0, 0, 0, 0 },        /* last not inside the file */
    { "bytes 5-9/9", 0, 0, 0, 0 },
    { "items 0-1/2", 0, 0, 0, 0 },          /* another unit */
    { "bytes 0-1/2x", 0, 0, 0, 0 },         /* trailing junk */
    { "bytes 0-1,3-4/5", 0, 0, 0, 0 },      /* more than one range */
    { "bytes -1-2/3", 0, 0, 0, 0 },
    { "bytes 0-1/99999999999999999999999", 0, 0, 0, 0 }, /* too large */
    { "bytes", 0, 0, 0, 0 },
    { "", 0, 0, 0, 0 },
  };
  size_t i;

  for(i = 0; i < CURL_ARRAYSIZE(cases); i++) {
    curl_off_t first = -1;
    curl_off_t last = -1;
    curl_off_t complete = -1;
    int rc = split_content_range(cases[i].in, &first, &last, &complete);
    if(cases[i].ok) {
      if(rc || (first != cases[i].first) || (last != cases[i].last) ||
         (complete != cases[i].complete)) {
        curl_mprintf("'%s' parsed wrong\n", cases[i].in);
        unitfail++;
      }
    }
    else if(!rc) {
      curl_mprintf("'%s' was accepted\n", cases[i].in);
      unitfail++;
    }
  }

  UNITTEST_END_SIMPLE
}
