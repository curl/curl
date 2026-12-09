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
#include "tool_sdecls.h"
#include "tool_operate.h"
#include "tool_cb_prg.h"

static CURLcode test_tool4051(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE
  struct per_transfer per;
  struct OperationConfig config;
  FILE *out = curlx_fopen(arg, "wb");
  fail_unless(out, "open progress output");
  if(out) {
    memset(&per, 0, sizeof(per));
    memset(&config, 0, sizeof(config));
    per.config = &config;
    per.progressbar.calls = 1;
    per.progressbar.out = out;
    per.progressbar.bar = 22;
    per.progressbar.barmove = 1;
    tool_progress_cb(&per, 0, 1, 0, 0);
    fail_unless(ftell(out) == 23, "one CR and 22 columns");
    curlx_fclose(out);
  }
  UNITTEST_END_SIMPLE
}
