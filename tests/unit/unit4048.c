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
#include "curl_sasl.h"

static CURLcode test_unit4048(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE
#if !defined(CURL_DISABLE_IMAP) || !defined(CURL_DISABLE_SMTP) || \
  !defined(CURL_DISABLE_POP3) ||                                  \
  (!defined(CURL_DISABLE_LDAP) && defined(USE_OPENLDAP))
  size_t len = 42;
  fail_unless(!Curl_sasl_decode_mech("UNKNOWN", 7, &len) && !len,
              "unknown mechanism must clear length");
  fail_unless(!Curl_sasl_decode_mech("PLAIN-X", 7, &len) && !len,
              "partial match must clear length");
  fail_unless(Curl_sasl_decode_mech("PLAIN", 5, &len) && len == 5,
              "known mechanism length");
#endif
  UNITTEST_END_SIMPLE
}
