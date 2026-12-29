#ifndef HEADER_CURL_STRCASE_H
#define HEADER_CURL_STRCASE_H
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

/* Mapping tables for plain ASCII case conversion, defined in strcase.c.
   Declared here so the conversions below inline at every call site without
   relying on LTO or a unity build: casecompare() invokes one of them twice
   per byte compared, where the call costs more than the lookup itself. */
extern const unsigned char Curl_touppermap[256];
extern const unsigned char Curl_tolowermap[256];

/* Portable, consistent toupper/tolower. Do not use toupper()/tolower() from
   <ctype.h>, whose behavior is altered by the current locale. */
static CURL_INLINE char Curl_raw_toupper(char in)
{
  return (char)Curl_touppermap[(unsigned char)in];
}

static CURL_INLINE char Curl_raw_tolower(char in)
{
  return (char)Curl_tolowermap[(unsigned char)in];
}

/* The single implementation of the bounded case-insensitive comparison,
   for callers that know both pointers are non-NULL. curl_strnequal() in
   strequal.c delegates to it after its NULL checks. Inlined so that
   comparisons against a string literal, where the length is a
   compile-time constant, unroll at the call site instead of paying a
   call into the public API function for every candidate header name.
   The exact-match test first avoids the mapping table lookups for the
   common case of a peer using the same casing as the literal. Note the
   asymmetric handling of a shorter first string. */
static CURL_INLINE bool Curl_strnequal(const char *first,
                                       const char *second, size_t max)
{
  while(max && *first) {
    if((*first != *second) &&
       (Curl_raw_toupper(*first) != Curl_raw_toupper(*second)))
      return FALSE;
    max--;
    first++;
    second++;
  }
  if(max == 0)
    return TRUE; /* they are equal this far */

  return Curl_raw_toupper(*first) == Curl_raw_toupper(*second);
}

/* checkprefix() is a shorter version of the above, used when the first
   argument is the string literal */
#define checkprefix(a, b) curl_strnequal(b, STRCONST(a))

void Curl_strntoupper(char *dest, const char *src, size_t n);
void Curl_strntolower(char *dest, const char *src, size_t n);

bool Curl_safecmp(const char *a, const char *b);
int Curl_timestrcmp(const char *a, const char *b);

#endif /* HEADER_CURL_STRCASE_H */
