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

/*
 * Note:
 *
 * Since the URL parser by default only accepts schemes that *this instance*
 * of libcurl supports, make sure that the test1560 file lists all the schemes
 * that this test assumes to be present!
 */

#include "first.h"
#if defined(USE_LIBIDN2) || defined(USE_WIN32_IDN) || defined(USE_APPLE_IDN)
#define USE_IDN
#endif

static int checkparts(CURLU *u, const char *in, const char *wanted,
                      unsigned int getflags)
{
  int i;
  CURLUcode rc;
  char buf[256];
  char *bufp = &buf[0];
  size_t len = sizeof(buf);

  struct part {
    CURLUPart part;
    const char *name;
  };

  struct part parts[] = {
    { CURLUPART_SCHEME, "scheme" },
    { CURLUPART_USER, "user" },
    { CURLUPART_PASSWORD, "password" },
    { CURLUPART_OPTIONS, "options" },
    { CURLUPART_HOST, "host" },
    { CURLUPART_PORT, "port" },
    { CURLUPART_PATH, "path" },
    { CURLUPART_QUERY, "query" },
    { CURLUPART_FRAGMENT, "fragment" },
    { CURLUPART_URL, NULL }
  };
  memset(buf, 0, sizeof(buf));

  for(i = 0; parts[i].name; i++) {
    char *p = NULL;
    char *z = NULL;
    size_t n;
    rc = curl_url_get(u, parts[i].part, &p, getflags);
    if(!rc && p) {
      if((parts[i].part == CURLUPART_HOST) && (p[0] == '['))
        /* an IPv6 numerical address host, get the zone */
        (void)curl_url_get(u, CURLUPART_ZONEID, &z, getflags);
      curl_msnprintf(bufp, len, "%s%s%s%s", buf[0] ? " | " : "", p,
                     z ? " " : "", z ? z : "");
    }
    else
      curl_msnprintf(bufp, len, "%s[%d]", buf[0] ? " | " : "", (int)rc);

    n = strlen(bufp);
    bufp += n;
    len -= n;
    curl_free(p);
    curl_free(z);
  }
  if(strcmp(buf, wanted)) {
    curl_mfprintf(stderr, "in: %s\nwanted: %s\ngot:    %s\n", in, wanted, buf);
    return 1;
  }
  return 0;
}

struct redircase {
  const char *in;
  const char *set;
  const char *out;
  unsigned int urlflags;
  unsigned int setflags;
  CURLUcode ucode;
};

struct setcase {
  const char *in;
  const char *set;
  const char *out;
  unsigned int urlflags;
  unsigned int setflags;
  CURLUcode ucode; /* for the main URL set */
  CURLUcode pcode; /* for updating parts */
};

struct setgetcase {
  const char *in;
  const char *set;
  const char *out;
  unsigned int urlflags; /* for setting the URL */
  unsigned int setflags; /* for updating parts */
  unsigned int getflags; /* for getting parts */
  CURLUcode pcode; /* for updating parts */
};

struct testcase {
  const char *in;
  const char *out;
  unsigned int urlflags;
  unsigned int getflags;
  CURLUcode ucode;
};

struct urltestcase {
  const char *in;
  const char *out;
  unsigned int urlflags; /* pass to curl_url() */
  unsigned int getflags; /* pass to curl_url_get() */
  CURLUcode ucode;
};

struct querycase {
  const char *in;
  const char *q;
  const char *out;
  unsigned int urlflags; /* pass to curl_url() */
  unsigned int qflags; /* pass to curl_url_get() */
  CURLUcode ucode;
};

struct clearurlcase {
  CURLUPart part;
  const char *in;
  const char *out;
  CURLUcode ucode;
};

static const struct testcase get_parts_list[] = {
  { "https://@example.com",
    "https |  | [12] | [13] | example.com | [15] | / | [16] | [17]",
    0, CURLU_URLENCODE, CURLUE_OK },
  { "https://@example.com",
    "https |  | [12] | [13] | example.com | [15] | / | [16] | [17]",
    0, 0, CURLUE_OK },
  /* backslash mistakes */
  {"http:\\\\hostname", "",
   CURLU_GUESS_SCHEME, 0, CURLUE_BACKSLASH },
  {"http:\\\\hostname:1234", "",
   CURLU_GUESS_SCHEME, 0, CURLUE_BACKSLASH },
  {"http://hostname:1111\\path", "",
   0, 0, CURLUE_BACKSLASH },

  /* non-supported URL without hostname */
  {"weird:///path",
   "weird | [11] | [12] | [13] |  | [15] | /path | [16] | [17]",
   CURLU_NON_SUPPORT_SCHEME|CURLU_NO_AUTHORITY, 0, CURLUE_OK},
  /* non-supported URL without hostname, using path with multiple leading
     slashes */
  {"weird:////path",
   "weird | [11] | [12] | [13] |  | [15] | //path | [16] | [17]",
   CURLU_NON_SUPPORT_SCHEME|CURLU_NO_AUTHORITY, 0, CURLUE_OK},

  /* RFC 4291 IPv4-Mapped IPv6 Addresses */
  {"https://[0:0:0:0:0:FFFF:129.144.52.38]:1234",
   "https | [11] | [12] | [13] | [::ffff:129.144.52.38] | 1234 "
   "| / | [16] | [17]", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[::FFFF:127.0.0.1]:1234",
   "https | [11] | [12] | [13] | [::ffff:127.0.0.1] | 1234 "
   "| / | [16] | [17]", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[::13.1.68.3]:1234",
   "https | [11] | [12] | [13] | [::13.1.68.3] | 1234 "
   "| / | [16] | [17]", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[0:0:0:0:0:FFFF:7f00:0001]:1234",
   "https | [11] | [12] | [13] | [::ffff:127.0.0.1] | 1234 "
   "| / | [16] | [17]", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[::FFFF:7f00:0001]:1234",
   "https | [11] | [12] | [13] | [::ffff:127.0.0.1] | 1234 "
   "| / | [16] | [17]", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[::ffff:7f00:1]:1234",
   "https | [11] | [12] | [13] | [::ffff:127.0.0.1] | 1234 "
   "| / | [16] | [17]", 0, 0, CURLUE_OK},
  {"https://[%3A%3A13%2e1%2e68%2e3%25eth0]:1234",
   "https | [11] | [12] | [13] | [::13.1.68.3] eth0 | 1234 "
   "| / | [16] | [17]", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[%3A%3A13%2e1%2e68%2e3%2525eth0]:1234",
   "https | [11] | [12] | [13] | [::13.1.68.3] 25eth0 | 1234 "
   "| / | [16] | [17]", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[0:0:0:0:0:0:0d01:4403]:1234",
   "https | [11] | [12] | [13] | [::13.1.68.3] | 1234 "
   "| / | [16] | [17]", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  { /* query and fragments with control characters */
    "http://host/path/?a\001#b\002",
    "http | [11] | [12] | [13] | host | [15] | /path/ | a%01 | b%02",
    CURLU_URLENCODE, 0, CURLUE_OK },
  { /* Control code in port number is never okay, even when URL encoding */
    "http://host:\x1f""80/path/",
    "", CURLU_URLENCODE, 0, CURLUE_BAD_PORT_NUMBER },
  { /* Control code in scheme never okay, even when URL encoding */
    "http\x1f://host/path/",
    "", CURLU_URLENCODE, 0, CURLUE_BAD_SCHEME },
  { /* Control code in separator never okay, even when URL encoding */
    "http:/%1f/host/path/",
    "", CURLU_URLENCODE, 0, CURLUE_BAD_HOSTNAME },
  { /* Path with control characters */
    "http://host/path\001with\002ctrl/",
    "http | [11] | [12] | [13] | host | [15] | /path%01with%02ctrl/ | [16] |"
    " [17]",
    CURLU_URLENCODE, 0, CURLUE_OK },
  { /* Path with control characters and space! */
    "http://host/path\x7fwith space/",
    "http | [11] | [12] | [13] | host | [15] | /path%7Fwith%20space/ | [16] "
    "| [17]", CURLU_URLENCODE, 0, CURLUE_OK },
  { /* Ensure %2f is NOT normalized to / even if path-as-is is NOT set */
    "http://host/path%2f..%2f/",
    "http | [11] | [12] | [13] | host | [15] | /path%2f..%2f/ | [16] | [17]",
    0, 0, CURLUE_OK },
  { /* Set without scheme using guess, then get without it */
    "example.com/path",
    "[10] | [11] | [12] | [13] | example.com | [15] | /path | [16] | [17]",
    CURLU_GUESS_SCHEME, CURLU_NO_GUESS_SCHEME, CURLUE_OK
  },
  { /* CURLU_GET_EMPTY: ensures empty query/fragments are returned as "" not
       NULL */
    "http://host/path?#",
    "http | [11] | [12] | [13] | host | [15] | /path |  | ",
    0, CURLU_GET_EMPTY, CURLUE_OK },
  { /* Port number overflow ( > 65535 ) */
    "http://host:65536/",
    "", 0, 0, CURLUE_BAD_PORT_NUMBER },
  { /* Port zero - often discouraged/invalid in URLs */
    "http://host:0/",
    "http | [11] | [12] | [13] | host | 0 | / | [16] | [17]",
    0, 0, CURLUE_OK },
  { /* Leading zeros in port */
    "http://host:00080/",
    "http | [11] | [12] | [13] | host | 80 | / | [16] | [17]",
    0, 0, CURLUE_OK },
  { /* Single dot host - not ok */
    "http://./",
    "",
    0, 0, CURLUE_BAD_HOSTNAME },
  { /* Host starting with a dash (RFC 1123 technically allows it, but many
       parsers do not) */
    "http://-atest/",
    "http | [11] | [12] | [13] | -atest | [15] | / | [16] | [17]",
    0, 0, CURLUE_OK },
  { /* Multiple trailing dots is not okay */
    "http://example.com../",
    "",
    0, 0, CURLUE_BAD_HOSTNAME },
  {  /* Empty IPv6 Zone ID */
    "http://[fe80::1%]/",
    "", 0, 0, CURLUE_BAD_IPV6 },
  { /* Zone ID with escaped characters */
    "http://[fe80::1%25eth0]/",
    "http | [11] | [12] | [13] | [fe80::1] eth0 | [15] | / | [16] | [17]",
    0, 0, CURLUE_OK },
  { "curl.se",
    "[10] | [11] | [12] | [13] | curl.se | [15] | / | [16] | [17]",
    CURLU_GUESS_SCHEME, CURLU_NO_GUESS_SCHEME, CURLUE_OK },
  { "https://curl.se:0/#",
    "https | [11] | [12] | [13] | curl.se | 0 | / | [16] | ",
    0, CURLU_GET_EMPTY, CURLUE_OK },
  { "https://curl.se/#",
    "https | [11] | [12] | [13] | curl.se | [15] | / | [16] | ",
    0, CURLU_GET_EMPTY, CURLUE_OK },
  { "https://curl.se/?#",
    "https | [11] | [12] | [13] | curl.se | [15] | / |  | ",
    0, CURLU_GET_EMPTY, CURLUE_OK },
  { "https://curl.se/?",
    "https | [11] | [12] | [13] | curl.se | [15] | / |  | [17]",
    0, CURLU_GET_EMPTY, CURLUE_OK },
  { "https://curl.se/?",
    "https | [11] | [12] | [13] | curl.se | [15] | / | [16] | [17]",
    0, 0, CURLUE_OK },
  { "https://curl.se/?#",
    "https | [11] | [12] | [13] | curl.se | [15] | / | [16] | [17]",
    0, 0, CURLUE_OK },
  { "https://curl.se/#  ",
    "https | [11] | [12] | [13] | curl.se | [15] | / | [16] | %20%20",
    CURLU_URLENCODE | CURLU_ALLOW_SPACE, 0, CURLUE_OK },
  { "", "", 0, 0, CURLUE_MALFORMED_INPUT },
  { " ", "", 0, 0, CURLUE_BAD_SCHEME },
  { "1h://example.net", "", 0, 0, CURLUE_BAD_SCHEME },
  { "..://example.net", "", 0, 0, CURLUE_BAD_SCHEME },
  { "-ht://example.net", "", 0, 0, CURLUE_BAD_SCHEME },
  { "+ftp://example.net", "", 0, 0, CURLUE_BAD_SCHEME },
  { "hej.hej://example.net",
    "hej.hej | [11] | [12] | [13] | example.net | [15] | / | [16] | [17]",
    CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_OK },
  { "ht-tp://example.net",
    "ht-tp | [11] | [12] | [13] | example.net | [15] | / | [16] | [17]",
    CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_OK },
  { "ftp+more://example.net",
    "ftp+more | [11] | [12] | [13] | example.net | [15] | / | [16] | [17]",
    CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_OK },
  { "f1337://example.net",
    "f1337 | [11] | [12] | [13] | example.net | [15] | / | [16] | [17]",
    CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_OK },
  { "https://user@example.net?hello# space ",
    "https | user | [12] | [13] | example.net | [15] | / | hello | "
    "%20space%20",
    CURLU_ALLOW_SPACE | CURLU_URLENCODE, 0, CURLUE_OK },
  { "https://test%test", "", 0, 0, CURLUE_BAD_HOSTNAME },
  { "https://example.com%252f%40@example.net",
    "https | example.com%2f@ | [12] | [13] | example.net | [15] | / "
    "| [16] | [17]",
    0, CURLU_URLDECODE, CURLUE_OK },
#ifdef USE_IDN
  /* https://sv.wikipedia.org/wiki/R%c3%a4ksm%c3%b6rg%c3%a5s
     U+00E4 Latin Small Letter A with Diaeresis
     U+00F6 Latin Small Letter O with Diaeresis
     U+00E5 Latin Small Letter A with Ring Above
   */
  { "https://r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s.se",
    "https | [11] | [12] | [13] | xn--rksmrgs-5wao1o.se | "
    "[15] | / | [16] | [17]", 0, CURLU_PUNYCODE, CURLUE_OK },
  { "https://xn--rksmrgs-5wao1o.se",
    "https | [11] | [12] | [13] | r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s.se | "
    "[15] | / | [16] | [17]", 0, CURLU_PUNY2IDN, CURLUE_OK },
  { "https://www.xn--rksmrgs-5wao1o.se",
    "https | [11] | [12] | [13] | www.r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s.se | "
    "[15] | / | [16] | [17]", 0, CURLU_PUNY2IDN, CURLUE_OK },
  { "https://www.r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s.se",
    "https | [11] | [12] | [13] | www.r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s.se | "
    "[15] | / | [16] | [17]", 0, CURLU_PUNY2IDN, CURLUE_OK },
  /* U+FF20 FULLWIDTH COMMERCIAL AT, decodes to '@' */
  { "https://trusted.example\xef\xbc\xa0"
    "evil.example/x",
    "https | [11] | [12] | [13] | [21] | "
    "[15] | /x | [16] | [17]", 0, CURLU_PUNYCODE, CURLUE_OK },
  { "https://r4---sn-abc.example/x",
    "https | [11] | [12] | [13] | r4---sn-abc.example | "
    "[15] | /x | [16] | [17]", 0, CURLU_PUNY2IDN, CURLUE_OK },
  { "https://xn--trustedevil-9s25d.example/x",
    "https | [11] | [12] | [13] | [21] | "
    "[15] | /x | [16] | [17]", 0, CURLU_PUNY2IDN, CURLUE_OK },
#else
  { "https://r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s.se",
    "https | [11] | [12] | [13] | [30] | [15] | / | [16] | [17]",
    0, CURLU_PUNYCODE, CURLUE_OK },
#endif
  /* U+2102  Double-Struck Capital C
     U+1D64  Latin Subscript Small Letter U
     U+24C7  Circled Latin Capital Letter R
     U+2112  Script Capital L
     U+3002  Ideographic Full Stop
     U+1D412 Mathematical Bold Capital S
     U+1F134 Squared Latin Capital Letter E
   */
  {"https://"
   "%e2%84%82%e1%b5%a4%e2%93%87%e2%84%92%e3%80%82%f0%9d%90%92%f0%9f%84%b4",
   "https | [11] | [12] | [13] | "
   "\xe2\x84\x82\xe1\xb5\xa4\xe2\x93\x87\xe2\x84\x92"
   "\xe3\x80\x82\xf0\x9d\x90\x92\xf0\x9f\x84\xb4"
   " | [15] | / | [16] | [17]",
   0, 0, CURLUE_OK},
  {"https://"
   "%e2%84%82%e1%b5%a4%e2%93%87%e2%84%92%e3%80%82%f0%9d%90%92%f0%9f%84%b4",
   "https | [11] | [12] | [13] | "
   "%E2%84%82%E1%B5%A4%E2%93%87%E2%84%92%E3%80%82%F0%9D%90%92%F0%9F%84%B4 "
   "| [15] | / | [16] | [17]",
   0, CURLU_URLENCODE, CURLUE_OK},
  {"https://"
   "\xe2\x84\x82\xe1\xb5\xa4\xe2\x93\x87\xe2\x84\x92"
   "\xe3\x80\x82\xf0\x9d\x90\x92\xf0\x9f\x84\xb4",
   "https | [11] | [12] | [13] | "
   "%E2%84%82%E1%B5%A4%E2%93%87%E2%84%92%E3%80%82%F0%9D%90%92%F0%9F%84%B4 "
   "| [15] | / | [16] | [17]",
   0, CURLU_URLENCODE, CURLUE_OK},
  {"https://user@example.net?he l lo",
   "https | user | [12] | [13] | example.net | [15] | / | he+l+lo | [17]",
   CURLU_ALLOW_SPACE, CURLU_URLENCODE, CURLUE_OK},
  {"https://user@example.net?he l lo",
   "https | user | [12] | [13] | example.net | [15] | / | he l lo | [17]",
   CURLU_ALLOW_SPACE, 0, CURLUE_OK},
  {"https://exam|ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam{}[]ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam{ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam}ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam]ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam\\ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam$ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam'ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam\"ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam^ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam`ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam*ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam<ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam>ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam=ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://exam;ple.net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://example,net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://example&net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://example+net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://example(net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://example)net", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://example.net/}",
   "https | [11] | [12] | [13] | example.net | [15] | /} | [16] | [17]",
   0, 0, CURLUE_OK},

  /* blank user is blank */
  {"https://:password@example.net",
   "https |  | password | [13] | example.net | [15] | / | [16] | [17]",
   0, 0, CURLUE_OK},
  /* blank user + blank password */
  {"https://:@example.net",
   "https |  |  | [13] | example.net | [15] | / | [16] | [17]",
   0, 0, CURLUE_OK},
  /* user-only (no password) */
  {"https://user@example.net",
   "https | user | [12] | [13] | example.net | [15] | / | [16] | [17]",
   0, 0, CURLUE_OK},
#ifndef CURL_DISABLE_WEBSOCKETS
  {"ws://example.com/color/?green",
   "ws | [11] | [12] | [13] | example.com | [15] | /color/ | green |"
   " [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK },
  {"wss://example.com/color/?green",
   "wss | [11] | [12] | [13] | example.com | [15] | /color/ | green |"
   " [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK },
#endif

  {"https://user:password@example.net/get?this=and#but frag then", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_FRAGMENT},
  {"https://user:password@example.net/get?this=and what", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_QUERY},
  {"https://user:password@example.net/ge t?this=and-what", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_PATH},
  {"https://user:pass word@example.net/get?this=and-what", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_PASSWORD},
  {"https://u ser:password@example.net/get?this=and-what", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_USER},
  {"imap://user:pass;opt ion@server/path", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_MALFORMED_INPUT},
  /* no space allowed in scheme */
  {"htt ps://user:password@example.net/get?this=and-what", "",
   CURLU_NON_SUPPORT_SCHEME | CURLU_ALLOW_SPACE, 0, CURLUE_BAD_SCHEME},
  {"https://user:password@example.net/get?this=and what",
   "https | user | password | [13] | example.net | [15] | /get | "
   "this=and what | [17]",
   CURLU_ALLOW_SPACE, 0, CURLUE_OK},
  {"https://user:password@example.net/ge t?this=and-what",
   "https | user | password | [13] | example.net | [15] | /ge t | "
   "this=and-what | [17]",
   CURLU_ALLOW_SPACE, 0, CURLUE_OK},
  {"https://user:pass word@example.net/get?this=and-what",
   "https | user | pass word | [13] | example.net | [15] | /get | "
   "this=and-what | [17]",
   CURLU_ALLOW_SPACE, 0, CURLUE_OK},
  {"https://u ser:password@example.net/get?this=and-what",
   "https | u ser | password | [13] | example.net | [15] | /get | "
   "this=and-what | [17]",
   CURLU_ALLOW_SPACE, 0, CURLUE_OK},
  {"https://user:password@example.net/ge t?this=and-what",
   "https | user | password | [13] | example.net | [15] | /ge%20t | "
   "this=and-what | [17]",
   CURLU_ALLOW_SPACE | CURLU_URLENCODE, 0, CURLUE_OK},
  {"[0:0:0:0:0:0:0:1]",
   "http | [11] | [12] | [13] | [::1] | [15] | / | [16] | [17]",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK },
  {"[::1]",
   "http | [11] | [12] | [13] | [::1] | [15] | / | [16] | [17]",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK },
  {"[::]",
   "http | [11] | [12] | [13] | [::] | [15] | / | [16] | [17]",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK },
  {"https://[::1]",
   "https | [11] | [12] | [13] | [::1] | [15] | / | [16] | [17]",
   0, 0, CURLUE_OK },
  {"user:moo@ftp.example.com/color/#green?no-red",
   "ftp | user | moo | [13] | ftp.example.com | [15] | /color/ | [16] | "
   "green?no-red",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK },
  {"ftp.user:moo@example.com/color/#green?no-red",
   "http | ftp.user | moo | [13] | example.com | [15] | /color/ | [16] | "
   "green?no-red",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK },
#ifdef _WIN32
  {"file:/C:\\programs\\foo",
   "file | [11] | [12] | [13] | [14] | [15] | C:\\programs\\foo | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"file://C:\\programs\\foo",
   "file | [11] | [12] | [13] | [14] | [15] | C:\\programs\\foo | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"file:///C:\\programs\\foo",
   "file | [11] | [12] | [13] | [14] | [15] | C:\\programs\\foo | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
#endif
  {"file://host.example.com/Share/path/to/file.txt", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_FILE_URL},
  {"https://example.com/color/#green?no-red",
   "https | [11] | [12] | [13] | example.com | [15] | /color/ | [16] | "
   "green?no-red",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK },
  {"https://example.com/color/#green#no-red",
   "https | [11] | [12] | [13] | example.com | [15] | /color/ | [16] | "
   "green#no-red",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK },
  {"https://example.com/color/?green#no-red",
   "https | [11] | [12] | [13] | example.com | [15] | /color/ | green | "
   "no-red",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK },
  {"https://example.com/#color/?green#no-red",
   "https | [11] | [12] | [13] | example.com | [15] | / | [16] | "
   "color/?green#no-red",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK },
  {"https://example.#com/color/?green#no-red",
   "https | [11] | [12] | [13] | example. | [15] | / | [16] | "
   "com/color/?green#no-red",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK },
  {"http://[ab.be:1]/x", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_IPV6},
  {"http://[ab.be]/x", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_IPV6},
  /* URL without hostname */
  {"http://a:b@/x", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_NO_HOST},
  {"boing:80",
   "https | [11] | [12] | [13] | boing | 80 | / | [16] | [17]",
   CURLU_DEFAULT_SCHEME | CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"http://[fd00:a41::50]:8080",
   "http | [11] | [12] | [13] | [fd00:a41::50] | 8080 | / | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://[fd00:a41::50]/",
   "http | [11] | [12] | [13] | [fd00:a41::50] | [15] | / | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://[fd00:a41::50]",
   "http | [11] | [12] | [13] | [fd00:a41::50] | [15] | / | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[::1%252]:1234",
   "https | [11] | [12] | [13] | [::1] 2 | 1234 | / | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},

  /* non-RFC6874 (unescaped '%') zone id, still accepted/normalized */
  {"https://[fe80::20c:29ff:fe9c:409b%eth0]:1234",
   "https | [11] | [12] | [13] | [fe80::20c:29ff:fe9c:409b] eth0 | 1234 "
   "| / | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://127.0.0.1:443",
   "https | [11] | [12] | [13] | 127.0.0.1 | [15] | / | [16] | [17]",
   0, CURLU_NO_DEFAULT_PORT, CURLUE_OK},
  {"http://%3a:%3a@ex4mple/%3f+?+%3f+%23#+%23%3f%g7",
   "http | : | : | [13] | ex4mple | [15] | /?+ |  ? # | +#?%g7",
   0, CURLU_URLDECODE, CURLUE_OK},
  {"http://%3a:%3a@ex4mple/%3f?%3f%35#%35%3f%g7",
   "http | %3a | %3a | [13] | ex4mple | [15] | /%3f | %3f%35 | %35%3f%g7",
   0, 0, CURLUE_OK},
  {"http://HO0_-st%41/",
   "http | [11] | [12] | [13] | HO0_-stA | [15] | / | [16] | [17]",
   0, 0, CURLUE_OK},
  {"file://hello.html",
   "",
   0, 0, CURLUE_BAD_FILE_URL},
  {"http://HO0_-st/",
   "http | [11] | [12] | [13] | HO0_-st | [15] | / | [16] | [17]",
   0, 0, CURLUE_OK},
  {"imap://user:pass;option@server/path",
   "imap | user | pass | option | server | [15] | /path | [16] | [17]",
   0, 0, CURLUE_OK},
  /* with the options first, the password can have a semicolon */
  {"imap://user;option:pa;ss@server/path",
   "imap | user | pa;ss | option | server | [15] | /path | [16] | [17]",
   0, 0, CURLUE_OK},
  /* the URL that curl_url_get() returns for that has the same parts */
  {"imap://user:pa%3Bss;option@server/path",
   "imap | user | pa;ss | option | server | [15] | /path | [16] | [17]",
   0, CURLU_URLDECODE, CURLUE_OK},
  {"http://user:pass;option@server/path",
   "http | user | pass;option | [13] | server | [15] | /path | [16] | [17]",
   0, 0, CURLUE_OK},
  {"file:/hello.html",
   "file | [11] | [12] | [13] | [14] | [15] | /hello.html | [16] | [17]",
   0, 0, CURLUE_OK},
  {"file:/h",
   "file | [11] | [12] | [13] | [14] | [15] | /h | [16] | [17]",
   0, 0, CURLUE_OK},
  {"file:/",
   "file | [11] | [12] | [13] | [14] | [15] | | [16] | [17]",
   0, 0, CURLUE_BAD_FILE_URL},
  {"file://127.0.0.1/hello.html",
   "file | [11] | [12] | [13] | [14] | [15] | /hello.html | [16] | [17]",
   0, 0, CURLUE_OK},
  {"file:////hello.html",
   "file | [11] | [12] | [13] | [14] | [15] | //hello.html | [16] | [17]",
   0, 0, CURLUE_OK},
  {"file:///hello.html",
   "file | [11] | [12] | [13] | [14] | [15] | /hello.html | [16] | [17]",
   0, 0, CURLUE_OK},

  /* verify that we get the right default ports */
  {"https://127.0.0.1",
   "https | [11] | [12] | [13] | 127.0.0.1 | 443 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"http://127.0.0.1",
   "http | [11] | [12] | [13] | 127.0.0.1 | 80 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"ftp://127.0.0.1",
   "ftp | [11] | [12] | [13] | 127.0.0.1 | 21 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"ftps://127.0.0.1",
   "ftps | [11] | [12] | [13] | 127.0.0.1 | 990 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"scp://127.0.0.1",
   "scp | [11] | [12] | [13] | 127.0.0.1 | 22 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"sftp://127.0.0.1",
   "sftp | [11] | [12] | [13] | 127.0.0.1 | 22 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"imap://127.0.0.1",
   "imap | [11] | [12] | [13] | 127.0.0.1 | 143 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"imaps://127.0.0.1",
   "imaps | [11] | [12] | [13] | 127.0.0.1 | 993 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"smtp://127.0.0.1",
   "smtp | [11] | [12] | [13] | 127.0.0.1 | 25 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"smtps://127.0.0.1",
   "smtps | [11] | [12] | [13] | 127.0.0.1 | 465 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"pop3://127.0.0.1",
   "pop3 | [11] | [12] | [13] | 127.0.0.1 | 110 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"pop3s://127.0.0.1",
   "pop3s | [11] | [12] | [13] | 127.0.0.1 | 995 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
#ifndef CURL_DISABLE_WEBSOCKETS
  {"ws://127.0.0.1",
   "ws | [11] | [12] | [13] | 127.0.0.1 | 80 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"wss://127.0.0.1",
   "wss | [11] | [12] | [13] | 127.0.0.1 | 443 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
#endif
  {"telnet://127.0.0.1",
   "telnet | [11] | [12] | [13] | 127.0.0.1 | 23 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"gopher://127.0.0.1",
   "gopher | [11] | [12] | [13] | 127.0.0.1 | 70 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"gophers://127.0.0.1",
   "gophers | [11] | [12] | [13] | 127.0.0.1 | 70 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
#ifndef CURL_DISABLE_LDAP
  {"ldap://127.0.0.1",
   "ldap | [11] | [12] | [13] | 127.0.0.1 | 389 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
  {"ldaps://127.0.0.1",
   "ldaps | [11] | [12] | [13] | 127.0.0.1 | 636 | / | [16] | [17]",
   0, CURLU_DEFAULT_PORT, CURLUE_OK},
#endif

  {"https://127.0.0.1",
   "https | [11] | [12] | [13] | 127.0.0.1 | [15] | / | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://[::1]:1234",
   "https | [11] | [12] | [13] | [::1] | 1234 | / | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://127abc.com",
   "https | [11] | [12] | [13] | 127abc.com | [15] | / | [16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https:// example.com?check", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_HOSTNAME},
  {"https://e x a m p l e.com?check", "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_HOSTNAME},
  {"https://example.com?check",
   "https | [11] | [12] | [13] | example.com | [15] | / | check | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://example.com:65536",
   "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_PORT_NUMBER},
  {"https://example.com:-1#moo",
   "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_PORT_NUMBER},
  {"https://example.com:0#moo",
   "https | [11] | [12] | [13] | example.com | 0 | / | "
   "[16] | moo",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://example.com:01#moo",
   "https | [11] | [12] | [13] | example.com | 1 | / | "
   "[16] | moo",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://example.com:1#moo",
   "https | [11] | [12] | [13] | example.com | 1 | / | "
   "[16] | moo",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://example.com#moo",
   "http | [11] | [12] | [13] | example.com | [15] | / | "
   "[16] | moo",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://example.com",
   "http | [11] | [12] | [13] | example.com | [15] | / | "
   "[16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://example.com/path/html",
   "http | [11] | [12] | [13] | example.com | [15] | /path/html | "
   "[16] | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://example.com/path/html?query=name",
   "http | [11] | [12] | [13] | example.com | [15] | /path/html | "
   "query=name | [17]",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://example.com/path/html?query=name#anchor",
   "http | [11] | [12] | [13] | example.com | [15] | /path/html | "
   "query=name | anchor",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://example.com:1234/path/html?query=name#anchor",
   "http | [11] | [12] | [13] | example.com | 1234 | /path/html | "
   "query=name | anchor",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http:///user:password@example.com:1234/path/html?query=name#anchor",
   "http | user | password | [13] | example.com | 1234 | /path/html | "
   "query=name | anchor",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"https://user:password@example.com:1234/path/html?query=name#anchor",
   "https | user | password | [13] | example.com | 1234 | /path/html | "
   "query=name | anchor",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http://user:password@example.com:1234/path/html?query=name#anchor",
   "http | user | password | [13] | example.com | 1234 | /path/html | "
   "query=name | anchor",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http:/user:password@example.com:1234/path/html?query=name#anchor",
   "http | user | password | [13] | example.com | 1234 | /path/html | "
   "query=name | anchor",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"http:////user:password@example.com:1234/path/html?query=name#anchor",
   "",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_BAD_SLASHES},
  { /* CURLU_DISALLOW_USER with user */
    "https://user@example.com", "", CURLU_DISALLOW_USER, 0,
    CURLUE_USER_NOT_ALLOWED },
  { /* CURLU_DISALLOW_USER with user:password */
    "https://user:password@example.com", "", CURLU_DISALLOW_USER, 0,
    CURLUE_USER_NOT_ALLOWED },
  { /* Hostname with trailing dot */
    "https://example.com./",
    "https | [11] | [12] | [13] | example.com. | [15] | / | [16] | [17]",
    0, 0, CURLUE_OK },
  {NULL, NULL, 0, 0, CURLUE_OK},
};

static const struct urltestcase get_url_list[] = {
  /* percent-encoded IP addresses */
  {"https://127.0.0.%31.", "https://127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://127.0.0.0%78f%46.", "https://127.0.0.255/", 0, 0, CURLUE_OK},
  {"https://%30%31%37%37%2e%31", "https://127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://[fe80%3A%3A20c%3A29ff%3Afe9c%3A409b]/",
   "https://[fe80::20c:29ff:fe9c:409b]/", 0, 0, CURLUE_OK },

  /* URL encoded [brackets] */
  {"https://%5bfe80%3A%3A20c%3A29ff%3Afe9c%3A409b%5c/",
   "", 0, 0, CURLUE_BAD_HOSTNAME },

  /* IPvFuture format */
  {"http://[v1.fe80::abcd]/", "", 0, 0, CURLUE_BAD_IPV6},

  /* trailing dot on valid host */
  {"http://example.com./", "http://example.com./", 0, 0, CURLUE_OK},

  /* the exact upper valid port boundary */
  {"http://host:65535/", "http://host:65535/", 0, 0, CURLUE_OK},

  /* Internationalized path (not host). */
  {"https://example.com/r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s",
   "https://example.com/r%C3%A4ksm%C3%B6rg%C3%A5s",
   CURLU_URLENCODE, 0, CURLUE_OK},

  /* weird fragments */
  {"http://host/#a#b", "http://host/#a#b", 0, 0, CURLUE_OK},

  /* Empty query parameter values */
  {"http://host/?a=", "http://host/?a=", 0, 0, CURLUE_OK},
  {"http://host/?a=&b=", "http://host/?a=&b=", 0, 0, CURLUE_OK},

  /* Percent-encoded userinfo */
  {"https://user%20name@example.com/", "https://user%20name@example.com/",
   0, 0, CURLUE_OK},
  {"https://user:pa%3Ass@example.com/", "https://user:pa%3Ass@example.com/",
   0, 0, CURLUE_OK},

  /* malformed unbracketed IPv6 */
  {"https://fe80:8080::1/", "", 0, 0, CURLUE_BAD_PORT_NUMBER},
  {"https://::1/", "", 0, 0, CURLUE_NO_HOST},

  /* Empty host with standard schemes */
  {"http:///", "", 0, 0, CURLUE_NO_HOST},
  {"https://?q=1", "", 0, 0, CURLUE_NO_HOST},

  /* Empty path segment normalization */
  {"http://example.com//", "http://example.com//", 0, 0, CURLUE_OK},
  {"http://example.com///foo", "http://example.com///foo", 0, 0, CURLUE_OK},

  /* Empty user and password combinations */
  {"http://@example.com/", "http://@example.com/", 0, 0, CURLUE_OK},
  {"http://user:@example.com/", "http://user:@example.com/", 0, 0, CURLUE_OK},
  {"http://:password@example.com/", "http://:password@example.com/",
   0, 0, CURLUE_OK},

  {"https://127.1.0x", "https://127.1.0x/", 0, 0, CURLUE_OK},
  {"https://127.0x", "https://127.0x/", 0, 0, CURLUE_OK},
  {"https://127.0x.1", "https://127.0x.1/", 0, 0, CURLUE_OK},
  {"https://127.1.1.0x", "https://127.1.1.0x/", 0, 0, CURLUE_OK},
  {"https://127.1.", "https://127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://127.1.:443", "https://127.0.0.1:443/", 0, 0, CURLUE_OK},
  {"https://127.1.?moo", "https://127.0.0.1/?moo", 0, 0, CURLUE_OK},
  {"https://127.1.#moo", "https://127.0.0.1/#moo", 0, 0, CURLUE_OK},
  {"https://127.1.a", "https://127.1.a/", 0, 0, CURLUE_OK},
  {"https://127.1..", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://127.1..:443", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://127.1..?moo", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://127.1..#moo", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://127.1.1.", "https://127.1.0.1/", 0, 0, CURLUE_OK},
  {"https://127.1.1./foo", "https://127.1.0.1/foo", 0, 0, CURLUE_OK},
  {"https://127.1.1.1.", "https://127.1.1.1/", 0, 0, CURLUE_OK},
  {"https://127.1", "https://127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://127.0.0.1.", "https://127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://127.0.0.0xff.", "https://127.0.0.255/", 0, 0, CURLUE_OK},
  {"https://127.0.0.1..", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://127.0.0.256..", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://hej./", "http://hej./", 0, 0, CURLUE_OK},
  {"http://hej../", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://hej.../", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://hej..../index.html", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://.", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://..", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://...", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"018.0.0.0", "http://018.0.0.0/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"08", "http://08/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0", "http://0.0.0.0/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"01", "http://0.0.0.1/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"02", "http://0.0.0.2/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"03", "http://0.0.0.3/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"04", "http://0.0.0.4/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"05", "http://0.0.0.5/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"06", "http://0.0.0.6/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"07", "http://0.0.0.7/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"07.1", "http://7.0.0.1/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"7.1", "http://7.0.0.1/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x7.1", "http://7.0.0.1/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x", "http://0x/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x1", "http://0.0.0.1/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x2", "http://0.0.0.2/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x3", "http://0.0.0.3/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x4", "http://0.0.0.4/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x5", "http://0.0.0.5/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x6", "http://0.0.0.6/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x7", "http://0.0.0.7/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x8", "http://0.0.0.8/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0x9", "http://0.0.0.9/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0xa", "http://0.0.0.10/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0xb", "http://0.0.0.11/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0xc", "http://0.0.0.12/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0xd", "http://0.0.0.13/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0xe", "http://0.0.0.14/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0xf", "http://0.0.0.15/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"0xg", "http://0xg/", CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"https://0/", "https://0.0.0.0/", 0, 0, CURLUE_OK},
  {"https://0.0x0/", "https://0.0.0.0/", 0, 0, CURLUE_OK},
  {"https://0.000/", "https://0.0.0.0/", 0, 0, CURLUE_OK},
  {"example.com",
   "example.com/",
   CURLU_GUESS_SCHEME, CURLU_NO_GUESS_SCHEME, CURLUE_OK},
  {"http://user@example.com?#",
   "http://user@example.com/?#",
   0, CURLU_GET_EMPTY, CURLUE_OK},
  /* WHATWG disagrees, it wants "https:/0.0.0.0/" */
  {"https://0x.0x.0", "https://0x.0x.0/", 0, 0, CURLUE_OK},

  {"https://example.com:000000000000000000000443/foo",
   "https://example.com/foo",
   0, CURLU_NO_DEFAULT_PORT, CURLUE_OK},
  {"https://example.com:000000000000000000000/foo",
   "https://example.com:0/foo",
   0, CURLU_NO_DEFAULT_PORT, CURLUE_OK},
  {"https://192.0x0000A80001", "https://192.168.0.1/", 0, 0, CURLUE_OK},
  {"https://0xffffffff", "https://255.255.255.255/", 0, 0, CURLUE_OK},
  {"https://1.0x1000000", "https://1.0x1000000/", 0, 0, CURLUE_OK},
  {"https://0x7f.1", "https://127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://0X7F.1", "https://127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://1.2.3.256.com", "https://1.2.3.256.com/", 0, 0, CURLUE_OK},
  {"https://10.com", "https://10.com/", 0, 0, CURLUE_OK},
  {"https://1.2.com", "https://1.2.com/", 0, 0, CURLUE_OK},
  {"https://1.2.3.com", "https://1.2.3.com/", 0, 0, CURLUE_OK},
  {"https://1.2.com.99", "https://1.2.com.99/", 0, 0, CURLUE_OK},
  {"https://[fe80::0000:20c:29ff:fe9c:409b]:80/moo",
   "https://[fe80::20c:29ff:fe9c:409b]:80/moo",
   0, 0, CURLUE_OK},
  {"https://[fe80::020c:29ff:fe9c:409b]:80/moo",
   "https://[fe80::20c:29ff:fe9c:409b]:80/moo",
   0, 0, CURLUE_OK},
  {"https://[fe80:0000:0000:0000:020c:29ff:fe9c:409b]:80/moo",
   "https://[fe80::20c:29ff:fe9c:409b]:80/moo",
   0, 0, CURLUE_OK},
  {"https://[fe80:0:0:0:409b::]:80/moo",
   "https://[fe80::409b:0:0:0]:80/moo",
   0, 0, CURLUE_OK},
  /* normalize to lower case */
  {"https://[FE80:0:A:0:409B:0:0:0]:80/moo",
   "https://[fe80:0:a:0:409b::]:80/moo",
   0, 0, CURLUE_OK},
  {"https://[::%25fakeit];80/moo",
   "",
   0, 0, CURLUE_BAD_PORT_NUMBER},
  {"https://[::%25fa keit]:80/moo",
   "",
   0, 0, CURLUE_BAD_IPV6},
  {"https://[::%25fa%\x7fkeit]:80/moo",
   "",
   0, 0, CURLUE_BAD_IPV6},
  {"https://[::%25fa keit]:80/moo",
   "",
   CURLU_ALLOW_SPACE, 0, CURLUE_BAD_IPV6},
  {"https://[::%25fake\tit]:80/moo",
   "",
   0, 0, CURLUE_BAD_HOSTNAME},
  {"https://[fe80::20c:29ff:fe9c:409b]-80/moo",
   "",
   0, 0, CURLUE_BAD_PORT_NUMBER},
#ifdef USE_IDN
  {"https://r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s.se/path?q#frag",
   "https://xn--rksmrgs-5wao1o.se/path?q#frag", 0, CURLU_PUNYCODE, CURLUE_OK},
#endif
  /* unsupported schemes with no guessing enabled */
  {"data:text/html;charset=utf-8;base64,PCFET0NUWVBFIEhUTUw+PG1ldGEgY",
   "", 0, 0, CURLUE_UNSUPPORTED_SCHEME},
  {"d:anything-really", "", 0, 0, CURLUE_UNSUPPORTED_SCHEME},
  {"about:config", "", 0, 0, CURLUE_UNSUPPORTED_SCHEME},
  {"example://foo", "", 0, 0, CURLUE_UNSUPPORTED_SCHEME},
  {"mailto:infobot@example.com?body=send%20current-issue", "", 0, 0,
   CURLUE_UNSUPPORTED_SCHEME},
  {"about:80", "https://about:80/", CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  /* percent encoded hostnames */
  {"http://example.com%40127.0.0.1/", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://example.com%21127.0.0.1/", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://example.com%3f127.0.0.1/", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://example.com%23127.0.0.1/", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://example.com%3a127.0.0.1/", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://example.com%09127.0.0.1/", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"http://example.com%2F127.0.0.1/", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://%41", "https://A/", 0, 0, CURLUE_OK},
  {"https://%20", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://%41%0D", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://%25", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://_%c0_", "https://_\xC0_/", 0, 0, CURLUE_OK},
  {"https://_%c0_", "https://_%C0_/", 0, CURLU_URLENCODE, CURLUE_OK},

  /* IPv4 trickeries */
  {"https://16843009", "https://1.1.1.1/", 0, 0, CURLUE_OK},
  {"https://0177.1", "https://127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://0111.02.0x3", "https://73.2.0.3/", 0, 0, CURLUE_OK},
  {"https://0111.02.0X3", "https://73.2.0.3/", 0, 0, CURLUE_OK},
  {"https://0111.02.0x3.", "https://73.2.0.3/", 0, 0, CURLUE_OK},
  {"https://0111.02.030", "https://73.2.0.24/", 0, 0, CURLUE_OK},
  {"https://0111.02.030.", "https://73.2.0.24/", 0, 0, CURLUE_OK},
  {"https://0xff.0xff.0377.255", "https://255.255.255.255/", 0, 0, CURLUE_OK},
  {"https://0XFF.0XFF.0377.255", "https://255.255.255.255/", 0, 0, CURLUE_OK},
  {"https://1.0xffffff", "https://1.255.255.255/", 0, 0, CURLUE_OK},
  /* IPv4 numerical overflows or syntax errors do not normalize */
  {"https://a127.0.0.1", "https://a127.0.0.1/", 0, 0, CURLUE_OK},
  {"https://\xff.127.0.0.1", "https://%FF.127.0.0.1/", 0, CURLU_URLENCODE,
   CURLUE_OK},
  {"https://127.-0.0.1", "https://127.-0.0.1/", 0, 0, CURLUE_OK},
  {"https://127.0. 1", "https://127.0.0.1/", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://1.2.3.256", "https://1.2.3.256/", 0, 0, CURLUE_OK},
  {"https://1.2.3.256.", "https://1.2.3.256./", 0, 0, CURLUE_OK},
  {"https://1.2.3.4.5", "https://1.2.3.4.5/", 0, 0, CURLUE_OK},
  {"https://1.2.0x100.3", "https://1.2.0x100.3/", 0, 0, CURLUE_OK},
  {"https://4294967296", "https://4294967296/", 0, 0, CURLUE_OK},
  {"https://123host", "https://123host/", 0, 0, CURLUE_OK},
  /* 40 bytes scheme is the max allowed */
  {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA://hostname/path",
   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa://hostname/path",
   CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_OK},
  /* 41 bytes scheme is not allowed */
  {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA://hostname/path",
   "",
   CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_BAD_SCHEME},
  {"https://[fe80::20c:29ff:fe9c:409b%]:1234",
   "",
   0, 0, CURLUE_BAD_IPV6},
  {"https://[fe80::20c:29ff:fe9c:409b%25]:1234",
   "",
   0, 0, CURLUE_BAD_IPV6},
  {"https://[fe80::20c:29ff:fe9c:409b%eth0]:1234",
   "https://[fe80::20c:29ff:fe9c:409b%25eth0]:1234/",
   0, 0, CURLUE_OK},
  {"https://[FE80::20C:29FF:FE9C:409B%eth0]:1234",
   "https://[fe80::20c:29ff:fe9c:409b%25eth0]:1234/",
   0, 0, CURLUE_OK},
  {"https://[::%25fakeit]/moo",
   "https://[::%25fakeit]/moo",
   0, 0, CURLUE_OK},
  {"smtp.example.com/path/html",
   "smtp://smtp.example.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"https.example.com/path/html",
   "http://https.example.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"dict.example.com/path/html",
   "dict://dict.example.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"pop3.example.com/path/html",
   "pop3://pop3.example.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
#ifndef CURL_DISABLE_LDAP
  {"ldap.example.com/path/html",
   "ldap://ldap.example.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
#endif
  {"imap.example.com/path/html",
   "imap://imap.example.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"ftp.example.com/path/html",
   "ftp://ftp.example.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"example.com/path/html",
   "http://example.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"smtp.com/path/html",
   "smtp://smtp.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"dict.com/path/html",
   "dict://dict.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"pop3.com/path/html",
   "pop3://pop3.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
#ifndef CURL_DISABLE_LDAP
  {"ldap.com/path/html",
   "ldap://ldap.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
#endif
  {"imap.com/path/html",
   "imap://imap.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"ftp.com/path/html",
   "ftp://ftp.com/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"smtp/path/html",
   "http://smtp/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"dict/path/html",
   "http://dict/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"pop3/path/html",
   "http://pop3/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
#ifndef CURL_DISABLE_LDAP
  {"ldap/path/html",
   "http://ldap/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
#endif
  {"imap/path/html",
   "http://imap/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"ftp/path/html",
   "http://ftp/path/html",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  {"HTTP://test/", "http://test/", 0, 0, CURLUE_OK},
  {"http://HO0_-st..~./", "http://HO0_-st..~./", 0, 0, CURLUE_OK},
  {"http:/@example.com: 123/", "", 0, 0, CURLUE_BAD_PORT_NUMBER},
  {"http:/@example.com:123 /", "", 0, 0, CURLUE_BAD_PORT_NUMBER},
  {"http:/@example.com:123a/", "", 0, 0, CURLUE_BAD_PORT_NUMBER},
  {"http://host/file\r", "", 0, 0, CURLUE_BAD_PATH},
  {"http://host/file?\r", "", 0, 0, CURLUE_BAD_QUERY},
  {"http://host/file?hello#\r", "", 0, 0, CURLUE_BAD_FRAGMENT},
  {"http://\r:hej@host/file", "", 0, 0, CURLUE_BAD_USER},
  {"http://hej:\r@host/file", "", 0, 0, CURLUE_BAD_PASSWORD},
  {"http://host/file\n\x03", "", 0, 0, CURLUE_BAD_PATH},
  {"htt\x02://host/file", "",
   CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_BAD_SCHEME},
  {" http://host/file", "", 0, 0, CURLUE_BAD_SCHEME},
  /* here the password ends at the semicolon and options is 'word' */
  {"imap://user:pass;word@host/file",
   "imap://user:pass;word@host/file",
   0, 0, CURLUE_OK},
  /* here the password has the semicolon */
  {"http://user:pass;word@host/file",
   "http://user:pass;word@host/file", 0, 0, CURLUE_OK},
  /* options first: the password has the semicolon, encoded so that it does
     not start the options */
  {"imap://user;opt:pass;word@host/file",
   "imap://user:pass%3Bword;opt@host/file", 0, 0, CURLUE_OK},
  /* the scheme is guessed after the login is parsed without options */
  {"user:pass;word@imap.example.com/",
   "imap://user:pass%3Bword@imap.example.com/",
   CURLU_GUESS_SCHEME, 0, CURLUE_OK},
  /* after a password, a colon in the options needs no encoding */
  {"pop3://:;:x@host/", "pop3://:;:x@host/", 0, 0, CURLUE_OK},
  {"file:///file.txt#moo", "file:///file.txt#moo", 0, 0, CURLUE_OK},
  {"file:////file.txt", "file:////file.txt", 0, 0, CURLUE_OK},
  {"file:///file.txt", "file:///file.txt", 0, 0, CURLUE_OK},
  {"file:///", "file:///", 0, 0, CURLUE_OK},
  {"file:///.", "file:///", 0, 0, CURLUE_OK},
  {"file:///./", "file:///", 0, 0, CURLUE_OK},
  {"file:///a", "file:///a", 0, 0, CURLUE_OK},
  {"file:./", "", 0, 0, CURLUE_BAD_FILE_URL},
  {"file:foo", "", 0, 0, CURLUE_BAD_FILE_URL},
  {"file:foo/bar", "", 0, 0, CURLUE_BAD_FILE_URL},
  {"file:?q", "", 0, 0, CURLUE_BAD_FILE_URL},
  {"file:#f", "", 0, 0, CURLUE_BAD_FILE_URL},
  {"http://example.com/hello/../here",
   "http://example.com/hello/../here",
   CURLU_PATH_AS_IS, 0, CURLUE_OK},
  {"http://example.com/hello/../here",
   "http://example.com/here",
   0, 0, CURLUE_OK},
  {"http://example.com:80",
   "http://example.com/",
   0, CURLU_NO_DEFAULT_PORT, CURLUE_OK},
  {"tp://example.com/path/html",
   "",
   0, 0, CURLUE_UNSUPPORTED_SCHEME},
  {"http://hello:fool@example.com",
   "",
   CURLU_DISALLOW_USER, 0, CURLUE_USER_NOT_ALLOWED},
  {"http:/@example.com:123",
   "http://@example.com:123/",
   0, 0, CURLUE_OK},
  {"http:/:password@example.com",
   "http://:password@example.com/",
   0, 0, CURLUE_OK},
  {"http://user@example.com?#",
   "http://user@example.com/",
   0, 0, CURLUE_OK},
  {"http://user@example.com?",
   "http://user@example.com/",
   0, 0, CURLUE_OK},
  {"http://user@example.com#anchor",
   "http://user@example.com/#anchor",
   0, 0, CURLUE_OK},
  {"example.com/path/html",
   "https://example.com/path/html",
   CURLU_DEFAULT_SCHEME, 0, CURLUE_OK},
  {"example.com/path/html",
   "",
   0, 0, CURLUE_BAD_SCHEME},
  {"http://user:password@example.com:1234/path/html?query=name#anchor",
   "http://user:password@example.com:1234/path/html?query=name#anchor",
   0, 0, CURLUE_OK},
  {"http://example.com:1234/path/html?query=name#anchor",
   "http://example.com:1234/path/html?query=name#anchor",
   0, 0, CURLUE_OK},
  {"http://example.com/path/html?query=name#anchor",
   "http://example.com/path/html?query=name#anchor",
   0, 0, CURLUE_OK},
  {"http://example.com/path/html?query=name",
   "http://example.com/path/html?query=name",
   0, 0, CURLUE_OK},
  {"http://example.com/path/html",
   "http://example.com/path/html",
   0, 0, CURLUE_OK},
  {"tp://example.com/path/html",
   "tp://example.com/path/html",
   CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_OK},
  {"custom-scheme://host?expected=test-good",
   "custom-scheme://host/?expected=test-good",
   CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_OK},
  {"custom-scheme://?expected=test-bad",
   "",
   CURLU_NON_SUPPORT_SCHEME, 0, CURLUE_NO_HOST},
  {"custom-scheme://?expected=test-new-good",
   "custom-scheme:///?expected=test-new-good",
   CURLU_NON_SUPPORT_SCHEME | CURLU_NO_AUTHORITY, 0, CURLUE_OK},
  {"custom-scheme://host?expected=test-still-good",
   "custom-scheme://host/?expected=test-still-good",
   CURLU_NON_SUPPORT_SCHEME | CURLU_NO_AUTHORITY, 0, CURLUE_OK},
  {"https://%41%0D%0A%42/", "", 0, 0, CURLUE_BAD_HOSTNAME},
  {"https://[fe80::1]:0/foo", "https://[fe80::1]:0/foo", 0, 0, CURLUE_OK},
  {NULL, NULL, 0, 0, CURLUE_OK}
};

static int checkurl(const char *org, const char *url, const char *out)
{
  if(strcmp(out, url)) {
    curl_mfprintf(stderr,
                  "Org:    %s\n"
                  "Wanted: %s\n"
                  "Got   : %s\n",
                  org, out, url);
    return 1;
  }
  return 0;
}

/* 1. Set the URL
   2. Set components
   3. Extract all components (not URL)
 */
static const struct setgetcase setget_parts_list[] = {
  {"https://example.com/",
   "query=\"\",",
   "https | [11] | [12] | [13] | example.com | [15] | / |  | [17]",
   0, 0, CURLU_GET_EMPTY, CURLUE_OK},
  {"https://example.com/",
   "fragment=\"\",",
   "https | [11] | [12] | [13] | example.com | [15] | / | [16] | ",
   0, 0, CURLU_GET_EMPTY, CURLUE_OK},
  {"https://example.com/",
   "query=\"\",",
   "https | [11] | [12] | [13] | example.com | [15] | / | [16] | [17]",
   0, 0, 0, CURLUE_OK},
  /* blank parts remain blank when URL encoded */
  {"https://user:pass@example.com/",
   "user=\"\",password=\"\",options=\"\",query=\"\",fragment=\"\",",
   "https |  |  |  | example.com | [15] | / |  | ",
   0, CURLU_URLENCODE, CURLU_GET_EMPTY, CURLUE_OK},
  {"https://example.com",
   "path=get,",
   "https | [11] | [12] | [13] | example.com | [15] | /get | [16] | [17]",
   0, 0, 0, CURLUE_OK},
  {"https://example.com",
   "path=/get,",
   "https | [11] | [12] | [13] | example.com | [15] | /get | [16] | [17]",
   0, 0, 0, CURLUE_OK},
  {"https://example.com",
   "path=g e t,",
   "https | [11] | [12] | [13] | example.com | [15] | /g%20e%20t | "
   "[16] | [17]",
   0, CURLU_URLENCODE, 0, CURLUE_OK},
  {NULL, NULL, NULL, 0, 0, 0, CURLUE_OK}
};

/* !checksrc! disable SPACEBEFORECOMMA 1 */
static const struct setcase set_parts_list[] = {
  {"https://example.com/",
   "path=one /$!$&'()*+;=:@{}[]%,",
   "https://example.com/one%20/$!$&'()*+;=:@{}[]%25",
   0, CURLU_URLENCODE, CURLUE_OK, CURLUE_OK},
  {NULL, /* start fresh! */
   "scheme=https,path=/,url=\"\",", /* incomplete URL, redirect to "" */
   "https://example.com/",
   0, 0, CURLUE_OK, CURLUE_MALFORMED_INPUT},
  {NULL, /* start fresh! */
   "scheme=https,host=example.com,path=/,url=\"\",", /* redirect to "" */
   "https://example.com/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {NULL, /* start fresh! */
   "scheme=file,", /* no path set */
   "file:///",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "path=one\ntwo,",
   "https://example.com/one\ntwo",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "path=one\rtwo,",
   "https://example.com/one\rtwo",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "path=one\ntwo,",
   "https://example.com/one%0Atwo",
   0, CURLU_URLENCODE, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "path=one\rtwo,",
   "https://example.com/one%0Dtwo",
   0, CURLU_URLENCODE, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "host=[%3A%3Aa:b%25eth0],",
   "https://[::0.10.0.11%25eth0]/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "host=%43url.se,",
   "https://%43url.se/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "host=%25url.se,",
   "",
   0, 0, CURLUE_OK, CURLUE_BAD_HOSTNAME},
  {"https://example.com/?param=value",
   "query=\"\",",
   "https://example.com/?param=value&",
   0, CURLU_APPENDQUERY | CURLU_URLENCODE, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "host=\"\",",
   "https://example.com/",
   0, CURLU_URLENCODE, CURLUE_OK, CURLUE_BAD_HOSTNAME},
  {"https://example.com/",
   "host=\"\",",
   "https://example.com/",
   0, 0, CURLUE_OK, CURLUE_BAD_HOSTNAME},
  {"https://example.com",
   "path=get,",
   "https://example.com/get",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "scheme=ftp+-.123,",
   "ftp+-.123://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "scheme=1234,",
   "https://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_BAD_SCHEME},
  {"https://example.com/",
   "scheme=1http,",
   "https://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_BAD_SCHEME},
  {"https://example.com/",
   "scheme=-ftp,",
   "https://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_BAD_SCHEME},
  {"https://example.com/",
   "scheme=+ftp,",
   "https://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_BAD_SCHEME},
  {"https://example.com/",
   "scheme=.ftp,",
   "https://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_BAD_SCHEME},
  {"https://example.com/",
   "host=example.com%2fmoo,",
   "",
   0, /* get */
   0, /* set */
   CURLUE_OK, CURLUE_BAD_HOSTNAME},
  {"https://example.com/",
   "host=http://fake,",
   "",
   0, /* get */
   0, /* set */
   CURLUE_OK, CURLUE_BAD_HOSTNAME},
  {"https://example.com/",
   "host=test%,",
   "",
   0, /* get */
   0, /* set */
   CURLUE_OK, CURLUE_BAD_HOSTNAME},
  {"https://example.com/",
   "host=te st,",
   "",
   0, /* get */
   0, /* set */
   CURLUE_OK, CURLUE_BAD_HOSTNAME},
  {"https://example.com/",
   "host=0xff,", /* '++' there is no automatic URL decode when setting this
                  part */
   "https://0.0.0.255/",
   0, /* get */
   0, /* set */
   CURLUE_OK, CURLUE_OK},

  {"https://example.com/",
   "query=Al2cO3tDkcDZ3EWE5Lh+LX8TPHs,", /* contains '+' */
   "https://example.com/?Al2cO3tDkcDZ3EWE5Lh%2BLX8TPHs",
   CURLU_URLDECODE, /* decode on get */
   CURLU_URLENCODE, /* encode on set */
   CURLUE_OK, CURLUE_OK},

  {"https://example.com/",
   /* Set a bad scheme *including* :// */
   "scheme=https://,",
   "https://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_BAD_SCHEME},
  {"https://example.com/",
   /* Set a 41 bytes scheme. That is too long so the old scheme remains set. */
   "scheme=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbc,",
   "https://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_BAD_SCHEME},
  {"https://example.com/",
   /* set a 40 bytes scheme */
   "scheme=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,",
   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_OK},
  {"https://[::1%25fake]:1234/",
   "zoneid=NULL,",
   "https://[::1]:1234/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "host=[fe80::1%25eth0],",
   "https://[fe80::1%25eth0]/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "host=[fe80::1%25eth0],zoneid=NULL,",
   "https://[fe80::1]/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://host:1234/",
   "port=NULL,",
   "https://host/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://host:1234/",
   "port=\"\",",
   "https://host:1234/",
   0, 0, CURLUE_OK, CURLUE_BAD_PORT_NUMBER},
  {"https://host:1234/",
   "port=56 78,",
   "https://host:1234/",
   0, 0, CURLUE_OK, CURLUE_BAD_PORT_NUMBER},
  {"https://host:1234/",
   "port=0,",
   "https://host:0/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://host:1234/",
   "port=65535,",
   "https://host:65535/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://host:1234/",
   "port=65536,",
   "https://host:1234/",
   0, 0, CURLUE_OK, CURLUE_BAD_PORT_NUMBER},
  {"https://host/",
   "path=%4A%4b%4C,",
   "https://host/%4A%4B%4C",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://host/mooo?q#f",
   "path=NULL,query=NULL,fragment=NULL,",
   "https://host/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://user:secret@host/",
   "user=NULL,password=NULL,",
   "https://host/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {NULL,
   "scheme=https,user=   @:,host=foobar,",
   "https://%20%20%20%40%3A@foobar/",
   0, CURLU_URLENCODE, CURLUE_OK, CURLUE_OK},
  /* Setting a hostname with spaces is not OK: */
  {NULL,
   "scheme=https,host=  ,path= ,user= ,password= ,query= ,fragment= ,",
   "[nothing]",
   0, CURLU_URLENCODE, CURLUE_OK, CURLUE_BAD_HOSTNAME},
  {NULL,
   "scheme=https,host=foobar,path=/this /path /is /here,",
   "https://foobar/this%20/path%20/is%20/here",
   0, CURLU_URLENCODE, CURLUE_OK, CURLUE_OK},
  {NULL,
   "scheme=https,host=foobar,path=\xc3\xa4\xc3\xb6\xc3\xbc,",
   "https://foobar/%C3%A4%C3%B6%C3%BC",
   0, CURLU_URLENCODE, CURLUE_OK, CURLUE_OK},
  {"imap://user:secret;opt@host/",
   "options=updated,scheme=imaps,password=p4ssw0rd,",
   "imaps://user:p4ssw0rd;updated@host/",
   0, 0, CURLUE_NO_HOST, CURLUE_OK},
  {"imap://user:secret;optit@host/",
   "scheme=https,",
   "https://user:secret@host/",
   0, 0, CURLUE_NO_HOST, CURLUE_OK},
  /* without a password, as in CURLINFO_EFFECTIVE_URL, a colon in the options
     is encoded so that it does not start one */
  {"pop3://:;:x@host/",
   "user=NULL,password=NULL,",
   "pop3://;%3Ax@host/",
   0, 0, CURLUE_OK, CURLUE_OK},
  /* semicolons in the user and password are encoded for imap, where they
     would start the options */
  {"http://us;er:pa;ss@host/",
   "scheme=imap,",
   "imap://us%3Ber:pa%3Bss@host/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"file:///file#anchor",
   "scheme=https,host=example,",
   "https://example/file#anchor",
   0, 0, CURLUE_NO_HOST, CURLUE_OK},
  {NULL, /* start fresh! */
   "scheme=file,host=127.0.0.1,path=/no,user=anonymous,",
   "file:///no",
   0, 0, CURLUE_OK, CURLUE_OK},
  {NULL, /* start fresh! */
   "scheme=ftp,host=127.0.0.1,path=/no,user=anonymous,",
   "ftp://anonymous@127.0.0.1/no",
   0, 0, CURLUE_OK, CURLUE_OK},
  {NULL, /* start fresh! */
   "scheme=https,host=example.com,",
   "https://example.com/",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_OK},
  {"http://user:foo@example.com/path?query#frag",
   "fragment=changed,",
   "http://user:foo@example.com/path?query#changed",
   0, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK, CURLUE_OK},
  {"http://example.com/",
   "scheme=foo,", /* not accepted */
   "http://example.com/",
   0, 0, CURLUE_OK, CURLUE_UNSUPPORTED_SCHEME},
  {"http://example.com/",
   "scheme=https,path=/hello,fragment=snippet,",
   "https://example.com/hello#snippet",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"http://example.com:80",
   "user=foo,port=1922,",
   "http://foo@example.com:1922/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"http://example.com:80",
   "user=foo,password=bar,",
   "http://foo:bar@example.com:80/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"http://example.com:80",
   "user=foo,",
   "http://foo@example.com:80/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"http://example.com",
   "host=www.example.com,",
   "http://www.example.com/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"http://example.com:80",
   "scheme=ftp,",
   "ftp://example.com:80/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"custom-scheme://host",
   "host=\"\",",
   "custom-scheme://host/",
   CURLU_NON_SUPPORT_SCHEME, CURLU_NON_SUPPORT_SCHEME, CURLUE_OK,
   CURLUE_BAD_HOSTNAME},
  {"custom-scheme://host",
   "host=\"\",",
   "custom-scheme:///",
   CURLU_NON_SUPPORT_SCHEME, CURLU_NON_SUPPORT_SCHEME | CURLU_NO_AUTHORITY,
   CURLUE_OK, CURLUE_OK},
  {"custom-scheme://host",
   "host=\"\",",
   "custom-scheme:///",
   CURLU_NON_SUPPORT_SCHEME, CURLU_NON_SUPPORT_SCHEME | CURLU_NO_AUTHORITY |
   CURLU_URLENCODE, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "port=0,",
   "https://example.com:0/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "port=65535,",
   "https://example.com:65535/",
   0, 0, CURLUE_OK, CURLUE_OK},
  {"https://example.com/",
   "query=foo=bar,",
   "https://example.com/?foo=bar",
   0, CURLU_APPENDQUERY, CURLUE_OK, CURLUE_OK},
  {NULL, NULL, NULL, 0, 0, CURLUE_OK, CURLUE_OK}
};

static CURLUPart part2id(const char *part)
{
  if(!strcmp("url", part))
    return CURLUPART_URL;
  if(!strcmp("scheme", part))
    return CURLUPART_SCHEME;
  if(!strcmp("user", part))
    return CURLUPART_USER;
  if(!strcmp("password", part))
    return CURLUPART_PASSWORD;
  if(!strcmp("options", part))
    return CURLUPART_OPTIONS;
  if(!strcmp("host", part))
    return CURLUPART_HOST;
  if(!strcmp("port", part))
    return CURLUPART_PORT;
  if(!strcmp("path", part))
    return CURLUPART_PATH;
  if(!strcmp("query", part))
    return CURLUPART_QUERY;
  if(!strcmp("fragment", part))
    return CURLUPART_FRAGMENT;
  if(!strcmp("zoneid", part))
    return CURLUPART_ZONEID;
  /* NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange) */
  return (CURLUPart)9999; /* bad input => bad output */
}

static CURLUcode updateurl(CURLU *u, const char *cmd, unsigned int setflags)
{
  const char *p = cmd;
  CURLUcode uc;

  /* make sure the last command ends with a comma too! */
  while(p) {
    const char *e = strchr(p, ',');
    if(e) {
      size_t n = (size_t)(e - p);
      char buf[80];
      char part[80];
      char value[80];

      memset(part, 0, sizeof(part)); /* Avoid valgrind false positive. */
      memset(value, 0, sizeof(value)); /* Avoid valgrind false positive. */
      memcpy(buf, p, n);
      buf[n] = 0;
      /* !checksrc! disable BANNEDFUNC 1 */
      if(sscanf(buf, "%79[^=]=%79[^,]", part, value) == 2) {
        CURLUPart what = part2id(part);
#if 0
        /* for debugging this */
        curl_mfprintf(stderr, "%s = \"%s\" [%d]\n", part, value, what);
#endif
        if(what > CURLUPART_ZONEID)
          curl_mfprintf(stderr, "UNKNOWN part '%s'\n", part);

        if(!strcmp("NULL", value))
          uc = curl_url_set(u, what, NULL, setflags);
        else if(!strcmp("\"\"", value))
          uc = curl_url_set(u, what, "", setflags);
        else
          uc = curl_url_set(u, what, value, setflags);
        if(uc)
          return uc;
      }
      p = e + 1;
      continue;
    }
    break;
  }
  return CURLUE_OK;
}

static const struct redircase set_url_list[] = {
  {"https://example.com",
   "", /* blank redirect */
   "https://example.com/",
   0, 0, CURLUE_OK },
  {"file:///test?test#test",
   "", "file:///test?test",
   0, 0, CURLUE_OK},
  {"https://example.com/path?query#frag",
   "", "https://example.com/path?query",
   0, 0, CURLUE_OK},
  {"ftp://example.com/dir/file#anchor",
   "", "ftp://example.com/dir/file",
   0, 0, CURLUE_OK},
  {"http://example.com/path#frag",
   "", "http://example.com/path",
   0, 0, CURLUE_OK},
  {"http://example.com/#frag",
   "", "http://example.com/",
   0, 0, CURLUE_OK},
  {"http://user:pass@example.com/path?query#frag",
   "", "http://user:pass@example.com/path?query",
   0, 0, CURLUE_OK},
  {"http://example.com:8080/path?query#frag",
   "", "http://example.com:8080/path?query",
   0, 0, CURLUE_OK},
  {"https://user:pass@example.com:8443/path?query#frag",
   "", "https://user:pass@example.com:8443/path?query",
   0, 0, CURLUE_OK},
  {"http://[::1]/path#frag",
   "", "http://[::1]/path",
   0, 0, CURLUE_OK},
  {"http://firstplace.example.com/want/1314",
   "//somewhere.example.com/reply/1314",
   "http://somewhere.example.com/reply/1314",
   0, 0, CURLUE_OK },
  {"http://127.0.0.1:46383/want?uri=http://anything/276?secondq/276",
   "data/2760002.txt?coolsite=http://anotherurl/?a_second/2760002",
   "http://127.0.0.1:46383/"
   "data/2760002.txt?coolsite=http://anotherurl/?a_second/2760002",
   0, 0, CURLUE_OK },
  {"file:///basic#", "#yay",
   "file:///basic#yay", 0, 0, CURLUE_OK},
  {"file:///basic", "?yay",
   "file:///basic?yay", 0, 0, CURLUE_OK},
  {"file:///basic?", "?yay",
   "file:///basic?yay", 0, 0, CURLUE_OK},
  {"file:///basic?hello", "#frag",
   "file:///basic?hello#frag", 0, 0, CURLUE_OK},
  {"file:///basic?hello", "?q",
   "file:///basic?q", 0, 0, CURLUE_OK},
  {"http://example.org#without/ash", "/moo#frag",
   "http://example.org/moo#frag",
   0, 0, CURLUE_OK},
  {"http://example.org/", "../path/././../././../moo",
   "http://example.org/moo",
   0, 0, CURLUE_OK},
  {"http://example.org/", ".%2e/path/././../%2E/./../moo",
   "http://example.org/moo",
   0, 0, CURLUE_OK},
  {"http://example.org/", ".%2e/path/./%2e/.%2E/%2E/./%2e%2E/moo",
   "http://example.org/moo",
   0, 0, CURLUE_OK},

  {"http://example.org?bar/moo", "?weird",
   "http://example.org/?weird", 0, 0, CURLUE_OK},
  {"http://example.org/foo?bar", "?weird",
   "http://example.org/foo?weird", 0, 0, CURLUE_OK},
  {"http://example.org/foo", "?weird",
   "http://example.org/foo?weird", 0, 0, CURLUE_OK},
  {"http://example.org", "?weird",
   "http://example.org/?weird", 0, 0, CURLUE_OK},
  {"http://example.org/#original", "?weird#moo",
   "http://example.org/?weird#moo", 0, 0, CURLUE_OK},

  {"http://example.org?bar/moo#yes/path", "#new/slash",
   "http://example.org/?bar/moo#new/slash", 0, 0, CURLUE_OK},
  {"http://example.org/foo?bar", "#weird",
   "http://example.org/foo?bar#weird", 0, 0, CURLUE_OK},
  {"http://example.org/foo?bar#original", "#weird",
   "http://example.org/foo?bar#weird", 0, 0, CURLUE_OK},
  {"http://example.org/foo#original", "#weird",
   "http://example.org/foo#weird", 0, 0, CURLUE_OK},
  {"http://example.org/#original", "#weird",
   "http://example.org/#weird", 0, 0, CURLUE_OK},
  {"http://example.org#original", "#weird",
   "http://example.org/#weird", 0, 0, CURLUE_OK},
  {"http://example.org/foo?bar", "moo?hey#weird",
   "http://example.org/moo?hey#weird", 0, 0, CURLUE_OK},
  {"http://example.org/",
   "../path/././../../moo",
   "http://example.org/moo",
   0, 0, CURLUE_OK},
  {"http://example.org/",
   "//example.org/../path/../../",
   "http://example.org/",
   0, 0, CURLUE_OK},
  {"http://example.org/",
   "///example.org/../path/../../",
   "http://example.org/",
   0, 0, CURLUE_OK},
  {"http://example.org/foo/bar",
   ":23",
   "http://example.org/foo/:23",
   0, 0, CURLUE_OK},
  {"http://example.org/foo/bar",
   "\\x",
   "http://example.org/foo/\\x",
   /* WHATWG disagrees */
   0, 0, CURLUE_OK},
  {"http://example.org/foo/bar",
   "#/",
   "http://example.org/foo/bar#/",
   0, 0, CURLUE_OK},
  {"http://example.org/foo/bar",
   "?/",
   "http://example.org/foo/bar?/",
   0, 0, CURLUE_OK},
  {"http://example.org/foo/bar",
   "#;?",
   "http://example.org/foo/bar#;?",
   0, 0, CURLUE_OK},
  {"http://example.org/foo/bar",
   "#",
   "http://example.org/foo/bar#",
   0, 0, CURLUE_OK},
  {"http://example.org/foo/bar",
   "?",
   "http://example.org/foo/bar?",
   0, 0, CURLUE_OK},
  {"http://example.org/foo/bar",
   "?#",
   "http://example.org/foo/bar?#",
   0, 0, CURLUE_OK},
  {"http://host/path?", "#new",
   "http://host/path?#new", 0, 0, CURLUE_OK},
  {"http://host/path?#", "#new",
   "http://host/path?#new", 0, 0, CURLUE_OK},
  {"http://host/path#", "?new",
   "http://host/path?new", 0, 0, CURLUE_OK},
  {"http://host/path?#", "?new",
   "http://host/path?new", 0, 0, CURLUE_OK},
  {"http://host/path?#", "sub",
   "http://host/sub", 0, 0, CURLUE_OK},
  {"http://example.com/please/../gimme/%TESTNUMBER?foobar#hello",
   "http://example.net/there/it/is/../../tes t case=/%TESTNUMBER0002? yes no",
   "http://example.net/there/tes%20t%20case=/%TESTNUMBER0002?+yes+no",
   0, CURLU_URLENCODE | CURLU_ALLOW_SPACE, CURLUE_OK},
  {"http://local.test?redirect=http://local.test:80?-321",
   "http://local.test:80?-123",
   "http://local.test:80/?-123",
   0, CURLU_URLENCODE | CURLU_ALLOW_SPACE, CURLUE_OK},
  {"http://local.test?redirect=http://local.test:80?-321",
   "http://local.test:80?-123",
   "http://local.test:80/?-123",
   0, 0, CURLUE_OK},
  {"http://example.org/static/favicon/wikipedia.ico",
   "//fake.example.com/licenses/by-sa/3.0/",
   "http://fake.example.com/licenses/by-sa/3.0/",
   0, 0, CURLUE_OK},
  {"https://example.org/static/favicon/wikipedia.ico",
   "//fake.example.com/licenses/by-sa/3.0/",
   "https://fake.example.com/licenses/by-sa/3.0/",
   0, 0, CURLUE_OK},
  {"file://localhost/path?query#frag",
   "foo#another",
   "file:///foo#another",
   0, 0, CURLUE_OK},
  {"http://example.com/path?query#frag",
   "https://two.example.com/bradnew",
   "https://two.example.com/bradnew",
   0, 0, CURLUE_OK},
  {"http://example.com/path?query#frag",
   "../../newpage#foo",
   "http://example.com/newpage#foo",
   0, 0, CURLUE_OK},
  {"http://user:foo@example.com/path?query#frag",
   "../../newpage",
   "http://user:foo@example.com/newpage",
   0, 0, CURLUE_OK},
  {"http://user:foo@example.com/path?query#frag",
   "../newpage",
   "http://user:foo@example.com/newpage",
   0, 0, CURLUE_OK},
  {"http://user:foo@example.com/path?query#frag",
   "http://?hi",
   "http:///?hi",
   0, CURLU_NO_AUTHORITY, CURLUE_OK},
  {"http://host/path", "?query", "http://host/path?query", 0, 0, CURLUE_OK},
  {"http://host/path", "#frag", "http://host/path#frag", 0, 0, CURLUE_OK},
  {NULL, NULL, NULL, 0, 0, CURLUE_OK}
};

#ifdef USE_IDN

struct idncase {
  const char *in;
  const char *out;
  CURLUcode ucode;
};

/* set the URL, extract it punycoded, check the return code */
static const struct idncase set_idn_url[] = {
  /* Fullwidth commercial at */
  { "https://trusted.example\xef\xbc\xa0" "evil.example/",
    NULL, CURLUE_BAD_HOSTNAME },
  /* Black question mark ornament (looks like a question mark)*/
  { "https://bad\xE2\x9D\x93" "host.example/",
    "https://xn--badhost-458d.example/", CURLUE_OK },
  /* Division Slash (looks like a slash) */
  { "https://bad\xE2\x88\x95" "host.example/",
    "https://xn--badhost-ef0d.example/", CURLUE_OK },
  /* Fullwidth Solidus (looks like a slash) */
  { "https://bad\xef\xbc\x8f" "host.example/",
    NULL, CURLUE_BAD_HOSTNAME},
  /* Fullwidth Stop (looks like a period) */
  { "https://bad\xef\xbc\x8e" "host.example/",
    "https://bad.host.example/", CURLUE_OK},
#ifdef USE_LIBIDN2
  /* Sharp s is kept by IDNA 2008 */
  { "https://stra\xc3\x9f" "e.example/",
    "https://xn--strae-oqa.example/", CURLUE_OK},
  /* Grinning face (not IDNA 2008) in one label must not make the sharp s
     in another label become "ss" */
  { "https://\xf0\x9f\x98\x80.stra\xc3\x9f" "e.example/",
    NULL, CURLUE_BAD_HOSTNAME},
  /* nor capital sharp s */
  { "https://\xf0\x9f\x98\x80.stra\xe1\xba\x9e" "e.example/",
    NULL, CURLUE_BAD_HOSTNAME},
  /* nor let final sigma become a regular sigma */
  { "https://\xf0\x9f\x98\x80.\xce\xb1\xcf\x82.example/",
    NULL, CURLUE_BAD_HOSTNAME},
  /* nor have a zero width non-joiner or joiner removed */
  { "https://a\xe2\x80\x8c" "b.example/",
    NULL, CURLUE_BAD_HOSTNAME},
  { "https://a\xe2\x80\x8d" "b.example/",
    NULL, CURLUE_BAD_HOSTNAME},
  /* nor bypass IDNA 2008 bidi validation */
  { "https://a\xd7\x90" "b.example/",
    NULL, CURLUE_BAD_HOSTNAME},
  /* while it alone still works */
  { "https://\xf0\x9f\x98\x80.example/",
    "https://xn--e28h.example/", CURLUE_OK},
#endif
};

static int set_idn(void)
{
  unsigned int i;
  int error = 0;

  for(i = 0; i < CURL_ARRAYSIZE(set_idn_url) && !error; i++) {
    CURLUcode rc;
    char *url;
    CURLU *urlp = curl_url();
    if(!urlp) {
      error++;
      break;
    }
    rc = curl_url_set(urlp, CURLUPART_URL, set_idn_url[i].in, 0);
    if(rc) {
      curl_mfprintf(stderr, "%s:%d Set URL returned %d (%s)\n",
                    __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
      error++;
    }

    rc = curl_url_get(urlp, CURLUPART_URL, &url, CURLU_PUNYCODE);
    if(rc != set_idn_url[i].ucode) {
      curl_mfprintf(stderr, "Get IDN URL\nin: %s\nreturned %d (expected %d)\n",
                    set_idn_url[i].in, (int)rc, (int)set_idn_url[i].ucode);
      error++;
    }
    else if(!url || !set_idn_url[i].out) {
      if(url) {
        curl_mfprintf(stderr, "Got IDN URL (%s) when expected none\n",
                      url);
        error++;
      }
      else if(set_idn_url[i].out) {
        curl_mfprintf(stderr, "Got no IDN URL when expected %s\n",
                      set_idn_url[i].out);
        error++;
      }
    }
    else if(strcmp(url, set_idn_url[i].out)) {
      curl_mfprintf(stderr, "Got IDN URL: %s\nexpected %s\n",
                    url, set_idn_url[i].out);
      error++;
    }
    curl_free(url);
    curl_url_cleanup(urlp);
  }
  return error;
}
#else
#define set_idn() 0
#endif

static int set_url(void)
{
  int i;
  int error = 0;

  for(i = 0; set_url_list[i].in && !error; i++) {
    CURLUcode rc;
    CURLU *urlp = curl_url();
    if(!urlp) {
      error++;
      break;
    }
    rc = curl_url_set(urlp, CURLUPART_URL, set_url_list[i].in,
                      set_url_list[i].urlflags);
    if(!rc) {
      rc = curl_url_set(urlp, CURLUPART_URL, set_url_list[i].set,
                        set_url_list[i].setflags);
      if(rc) {
        curl_mfprintf(stderr, "%s:%d Set URL %s returned %d (%s)\n",
                      __FILE__, __LINE__, set_url_list[i].set,
                      (int)rc, curl_url_strerror(rc));
        error++;
      }
      else {
        char *url = NULL;
        rc = curl_url_get(urlp, CURLUPART_URL, &url, CURLU_GET_EMPTY);
        if(rc) {
          curl_mfprintf(stderr, "%s:%d Get URL returned %d (%s)\n",
                        __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
          error++;
        }
        else if(checkurl(set_url_list[i].in, url, set_url_list[i].out)) {
          error++;
        }
        curl_free(url);
      }
    }
    else if(rc != set_url_list[i].ucode) {
      curl_mfprintf(stderr, "Set URL\nin: %s\nreturned %d (expected %d)\n",
                    set_url_list[i].in, (int)rc, (int)set_url_list[i].ucode);
      error++;
    }
    curl_url_cleanup(urlp);
  }
  return error;
}

/* 1. Set a URL
   2. Set one or more parts
   3. Extract and compare all parts - not the URL
 */
static int setget_parts(bool has_utf8)
{
  int i;
  int error = 0;

  for(i = 0; setget_parts_list[i].set && !error; i++) {
    CURLU *urlp = curl_url();
    if(!urlp) {
      error++;
      break;
    }
    if((setget_parts_list[i].getflags != CURLU_PUNYCODE &&
        setget_parts_list[i].getflags != CURLU_PUNY2IDN) || has_utf8) {
      CURLUcode rc;
      if(setget_parts_list[i].in)
        rc = curl_url_set(urlp, CURLUPART_URL, setget_parts_list[i].in,
                          setget_parts_list[i].urlflags);
      else
        rc = CURLUE_OK;
      if(!rc) {
        CURLUcode uc = updateurl(urlp, setget_parts_list[i].set,
                                 setget_parts_list[i].setflags);

        if(uc != setget_parts_list[i].pcode) {
          curl_mfprintf(stderr,
                        "updateurl\nin: %s\nreturned %d (expected %d)\n",
                        setget_parts_list[i].set,
                        (int)uc, (int)setget_parts_list[i].pcode);
          error++;
        }
        if(!uc && checkparts(urlp,
                             setget_parts_list[i].set,
                             setget_parts_list[i].out,
                             setget_parts_list[i].getflags))
          error++; /* add */
      }
      else if(rc != CURLUE_OK) {
        curl_mfprintf(stderr, "Set parts\nin: %s\nreturned %d (expected %d)\n",
                      setget_parts_list[i].in, (int)rc, 0);
        error++;
      }
    }
    curl_url_cleanup(urlp);
  }
  return error;
}

static int set_parts(void)
{
  int i;
  int error = 0;

  for(i = 0; set_parts_list[i].set && !error; i++) {
    CURLUcode rc;
    CURLU *urlp = curl_url();
    if(!urlp) {
      error++;
      break;
    }
    if(set_parts_list[i].in)
      rc = curl_url_set(urlp, CURLUPART_URL, set_parts_list[i].in,
                        set_parts_list[i].urlflags);
    else
      rc = CURLUE_OK;
    if(!rc) {
      char *url = NULL;
      CURLUcode uc = updateurl(urlp, set_parts_list[i].set,
                               set_parts_list[i].setflags);

      if(uc != set_parts_list[i].pcode) {
        curl_mfprintf(stderr, "updateurl\nin: %s\nreturned %d (expected %d)\n",
                      set_parts_list[i].set,
                      (int)uc, (int)set_parts_list[i].pcode);
        error++;
      }
      if(!uc) {
        /* only do this if it worked */
        rc = curl_url_get(urlp, CURLUPART_URL, &url, 0);
        if(rc) {
          curl_mfprintf(stderr, "%s:%d Get URL returned %d (%s)\n",
                        __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
          error++;
        }
        else if(checkurl(set_parts_list[i].in, url, set_parts_list[i].out)) {
          error++;
        }
      }
      curl_free(url);
    }
    else if(rc != set_parts_list[i].ucode) {
      curl_mfprintf(stderr, "Set parts\nin: %s\nreturned %d (expected %d)\n",
                    set_parts_list[i].in,
                    (int)rc, (int)set_parts_list[i].ucode);
      error++;
    }
    curl_url_cleanup(urlp);
  }
  return error;
}

static int get_url(bool has_utf8)
{
  int i;
  int error = 0;
  for(i = 0; get_url_list[i].in && !error; i++) {
    CURLU *urlp = curl_url();
    if(!urlp) {
      error++;
      break;
    }
    if((get_url_list[i].getflags != CURLU_PUNYCODE &&
        get_url_list[i].getflags != CURLU_PUNY2IDN) || has_utf8) {
      CURLUcode rc;
      rc = curl_url_set(urlp, CURLUPART_URL, get_url_list[i].in,
                        get_url_list[i].urlflags);
      if(!rc) {
        char *url = NULL;
        rc = curl_url_get(urlp, CURLUPART_URL, &url, get_url_list[i].getflags);
        if(rc) {
          curl_mfprintf(stderr, "%s:%d returned %d (%s). URL: '%s'\n",
                        __FILE__, __LINE__, (int)rc, curl_url_strerror(rc),
                        get_url_list[i].in);
          error++;
        }
        else if(checkurl(get_url_list[i].in, url, get_url_list[i].out)) {
          error++;
        }
        curl_free(url);
      }
      if(rc != get_url_list[i].ucode) {
        curl_mfprintf(stderr, "Get URL\nin: %s\nreturned %d (expected %d)\n",
                      get_url_list[i].in, (int)rc, (int)get_url_list[i].ucode);
        error++;
      }
    }
    curl_url_cleanup(urlp);
  }
  return error;
}

static int get_parts(bool has_utf8)
{
  int i;
  int error = 0;
  for(i = 0; get_parts_list[i].in && !error; i++) {
    CURLU *urlp = curl_url();
    if(!urlp) {
      error++;
      break;
    }
    if((get_parts_list[i].getflags != CURLU_PUNYCODE &&
        get_parts_list[i].getflags != CURLU_PUNY2IDN) || has_utf8) {
      CURLUcode rc;
      rc = curl_url_set(urlp, CURLUPART_URL,
                        get_parts_list[i].in,
                        get_parts_list[i].urlflags);
      if(rc != get_parts_list[i].ucode) {
        curl_mfprintf(stderr, "Get parts\nin: %s\nreturned %d (expected %d)\n",
                      get_parts_list[i].in,
                      (int)rc, (int)get_parts_list[i].ucode);
        error++;
      }
      else if(get_parts_list[i].ucode) {
        /* the expected error happened */
      }
      else if(checkparts(urlp, get_parts_list[i].in, get_parts_list[i].out,
                         get_parts_list[i].getflags))
        error++;
    }
    curl_url_cleanup(urlp);
  }
  return error;
}

static const struct querycase append_list[] = {
  {"HTTP://test/?s", "name=joe\x02", "http://test/?s&name=joe%02",
   0, CURLU_URLENCODE, CURLUE_OK},
  {"HTTP://test/?size=2#f", "name=joe=", "http://test/?size=2&name=joe%3D#f",
   0, CURLU_URLENCODE, CURLUE_OK},
  {"HTTP://test/?size=2#f", "name=joe doe",
   "http://test/?size=2&name=joe+doe#f",
   0, CURLU_URLENCODE, CURLUE_OK},
  {"HTTP://test/", "name=joe", "http://test/?name=joe", 0, 0, CURLUE_OK},
  {"HTTP://test/?size=2", "name=joe", "http://test/?size=2&name=joe",
   0, 0, CURLUE_OK},
  {"HTTP://test/?size=2&", "name=joe", "http://test/?size=2&name=joe",
   0, 0, CURLUE_OK},
  {"HTTP://test/?size=2#f", "name=joe", "http://test/?size=2&name=joe#f",
   0, 0, CURLUE_OK},
  {NULL, NULL, NULL, 0, 0, CURLUE_OK}
};

static int append(void)
{
  int i;
  int error = 0;
  for(i = 0; append_list[i].in && !error; i++) {
    CURLUcode rc;
    CURLU *urlp = curl_url();
    if(!urlp) {
      error++;
      break;
    }
    rc = curl_url_set(urlp, CURLUPART_URL,
                      append_list[i].in,
                      append_list[i].urlflags);
    if(rc)
      error++;
    else
      rc = curl_url_set(urlp, CURLUPART_QUERY,
                        append_list[i].q,
                        append_list[i].qflags | CURLU_APPENDQUERY);
    if(error)
      ;
    else if(rc != append_list[i].ucode) {
      curl_mfprintf(stderr, "Append\nin: %s\nreturned %d (expected %d)\n",
                    append_list[i].in, (int)rc, (int)append_list[i].ucode);
      error++;
    }
    else if(append_list[i].ucode) {
      /* the expected error happened */
    }
    else {
      char *url;
      rc = curl_url_get(urlp, CURLUPART_URL, &url, 0);
      if(rc) {
        curl_mfprintf(stderr, "%s:%d Get URL returned %d (%s)\n",
                      __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
        error++;
      }
      else {
        if(checkurl(append_list[i].in, url, append_list[i].out)) {
          error++;
        }
        curl_free(url);
      }
    }
    curl_url_cleanup(urlp);
  }
  return error;
}

static int scopeid(void)
{
  CURLU *u = curl_url();
  int error = 0;
  CURLUcode rc;
  char *url;
  if(!u)
    return 1;

  rc = curl_url_set(u, CURLUPART_URL,
                    "https://[fe80::20c:29ff:fe9c:409b%25eth0]/hello.html", 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr, "%s:%d curl_url_set returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }

  rc = curl_url_get(u, CURLUPART_HOST, &url, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_get CURLUPART_HOST returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }
  else {
    curl_free(url);
  }

  rc = curl_url_set(u, CURLUPART_HOST, "[::1]", 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_set CURLUPART_HOST returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }

  rc = curl_url_get(u, CURLUPART_URL, &url, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_get CURLUPART_URL returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }
  else {
    curl_free(url);
  }

  rc = curl_url_set(u, CURLUPART_HOST, "example.com", 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_set CURLUPART_HOST returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }

  rc = curl_url_get(u, CURLUPART_URL, &url, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_get CURLUPART_URL returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }
  else {
    curl_free(url);
  }

  rc = curl_url_set(u, CURLUPART_HOST, "[fe80::20c:29ff:fe9c:409b%25eth0]", 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_set CURLUPART_HOST returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }

  rc = curl_url_get(u, CURLUPART_URL, &url, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_get CURLUPART_URL returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }
  else {
    curl_free(url);
  }

  rc = curl_url_get(u, CURLUPART_HOST, &url, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_get CURLUPART_HOST returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }
  else {
    curl_free(url);
  }

  rc = curl_url_get(u, CURLUPART_ZONEID, &url, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_get CURLUPART_ZONEID returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }
  else {
    if(strcmp(url, "eth0")) {
      curl_mfprintf(stderr, "%s:%d unexpected zone id %s\n",
                    __FILE__, __LINE__, url);
      error++;
    }
    curl_free(url);
  }

  /* a failed host set must leave the existing zone id intact */
  rc = curl_url_set(u, CURLUPART_HOST, "bad host", 0);
  if(rc != CURLUE_BAD_HOSTNAME) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_set CURLUPART_HOST returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }

  rc = curl_url_get(u, CURLUPART_ZONEID, &url, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_get CURLUPART_ZONEID returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }
  else {
    if(strcmp(url, "eth0")) {
      curl_mfprintf(stderr, "%s:%d zone id changed to %s after failed set\n",
                    __FILE__, __LINE__, url);
      error++;
    }
    curl_free(url);
  }

  rc = curl_url_set(u, CURLUPART_ZONEID, "clown", 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_set CURLUPART_ZONEID returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }

  rc = curl_url_get(u, CURLUPART_URL, &url, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr,
                  "%s:%d curl_url_get CURLUPART_URL returned %d (%s)\n",
                  __FILE__, __LINE__, (int)rc, curl_url_strerror(rc));
    error++;
  }
  else {
    curl_free(url);
  }

  curl_url_cleanup(u);

  return error;
}

static int get_nothing(void)
{
  CURLU *u = curl_url();
  int error = 0;
  CURLUcode rc;
  char *p = NULL;
  if(!u)
    return 1;

  rc = curl_url_get(u, CURLUPART_SCHEME, &p, 0);
  if(rc != CURLUE_NO_SCHEME) {
    curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
    error++;
    curl_free(p);
  }

  rc = curl_url_get(u, CURLUPART_HOST, &p, 0);
  if(rc != CURLUE_NO_HOST) {
    curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
    error++;
    curl_free(p);
  }

  rc = curl_url_get(u, CURLUPART_USER, &p, 0);
  if(rc != CURLUE_NO_USER) {
    curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
    error++;
    curl_free(p);
  }

  rc = curl_url_get(u, CURLUPART_PASSWORD, &p, 0);
  if(rc != CURLUE_NO_PASSWORD) {
    curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
    error++;
    curl_free(p);
  }

  rc = curl_url_get(u, CURLUPART_OPTIONS, &p, 0);
  if(rc != CURLUE_NO_OPTIONS) {
    curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
    error++;
    curl_free(p);
  }

  rc = curl_url_get(u, CURLUPART_PATH, &p, 0);
  if(rc != CURLUE_OK) {
    curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
    error++;
  }
  else
    curl_free(p);

  rc = curl_url_get(u, CURLUPART_QUERY, &p, 0);
  if(rc != CURLUE_NO_QUERY) {
    curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
    error++;
    curl_free(p);
  }

  rc = curl_url_get(u, CURLUPART_FRAGMENT, &p, 0);
  if(rc != CURLUE_NO_FRAGMENT) {
    curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
    error++;
    curl_free(p);
  }

  rc = curl_url_get(u, CURLUPART_ZONEID, &p, 0);
  if(rc != CURLUE_NO_ZONEID) {
    curl_mfprintf(stderr, "unexpected return code %d on line %d\n", (int)rc,
                  __LINE__);
    error++;
    curl_free(p);
  }

  curl_url_cleanup(u);

  return error;
}

static const struct clearurlcase clear_url_list[] = {
  { CURLUPART_SCHEME, "http", NULL, CURLUE_NO_SCHEME },
  { CURLUPART_USER, "user", NULL, CURLUE_NO_USER },
  { CURLUPART_PASSWORD, "password", NULL, CURLUE_NO_PASSWORD },
  { CURLUPART_OPTIONS, "options", NULL, CURLUE_NO_OPTIONS },
  { CURLUPART_HOST, "host", NULL, CURLUE_NO_HOST },
  { CURLUPART_ZONEID, "eth0", NULL, CURLUE_NO_ZONEID },
  { CURLUPART_PORT, "1234", NULL, CURLUE_NO_PORT },
  { CURLUPART_PATH, "/hello", "/", CURLUE_OK },
  { CURLUPART_QUERY, "a=b", NULL, CURLUE_NO_QUERY },
  { CURLUPART_FRAGMENT, "anchor", NULL, CURLUE_NO_FRAGMENT },
  { CURLUPART_URL, NULL, NULL, CURLUE_OK },
};

static int clear_url(void)
{
  CURLU *u = curl_url();
  int i, error = 0;
  CURLUcode rc;
  char *p = NULL;
  if(!u)
    return 1;

  for(i = 0; clear_url_list[i].in && !error; i++) {
    rc = curl_url_set(u, clear_url_list[i].part, clear_url_list[i].in, 0);
    if(rc != CURLUE_OK) {
      curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
      error++;
    }

    rc = curl_url_set(u, CURLUPART_URL, NULL, 0);
    if(rc != CURLUE_OK) {
      curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
      error++;
    }

    rc = curl_url_get(u, clear_url_list[i].part, &p, 0);
    if(rc != clear_url_list[i].ucode ||
       (p && clear_url_list[i].out && strcmp(p, clear_url_list[i].out))) {

      curl_mfprintf(stderr, "unexpected return code line %d\n", __LINE__);
      error++;
    }
    if(rc == CURLUE_OK)
      curl_free(p);
  }

  curl_url_cleanup(u);

  return error;
}

static char total[128000];
static char bigpart[120000];

/*
 * verify ridiculous URL part sizes
 */
static int huge(void)
{
  static const char smallpart[] = "c";
  int i;
  CURLU *urlp = curl_url();
  CURLUcode rc;
  CURLUPart part[] = {
    CURLUPART_SCHEME,
    CURLUPART_USER,
    CURLUPART_PASSWORD,
    CURLUPART_HOST,
    CURLUPART_PATH,
    CURLUPART_QUERY,
    CURLUPART_FRAGMENT
  };
  int error = 0;
  if(!urlp)
    return 1;
  bigpart[0] = '/'; /* for the path */
  memset(&bigpart[1], 'a', sizeof(bigpart) - 2);
  bigpart[sizeof(bigpart) - 1] = 0;

  for(i = 0; i < 7; i++) {
    char *partp;
    curl_msnprintf(total, sizeof(total),
                   "%s://%s:%s@%s/%s?%s#%s",
                   (i == 0) ? &bigpart[1] : smallpart,
                   (i == 1) ? &bigpart[1] : smallpart,
                   (i == 2) ? &bigpart[1] : smallpart,
                   (i == 3) ? &bigpart[1] : smallpart,
                   (i == 4) ? &bigpart[1] : smallpart,
                   (i == 5) ? &bigpart[1] : smallpart,
                   (i == 6) ? &bigpart[1] : smallpart);
    rc = curl_url_set(urlp, CURLUPART_URL, total, CURLU_NON_SUPPORT_SCHEME);
    if((!i && (rc != CURLUE_BAD_SCHEME)) ||
       (i && rc)) {
      curl_mprintf("URL %d: failed to parse [%s]\n", i, total);
      error++;
    }

    /* only extract if the parse worked */
    if(!rc) {
      curl_url_get(urlp, part[i], &partp, 0);
      if(!partp || strcmp(partp, &bigpart[1 - (i == 4)])) {
        curl_mprintf("URL %d part %d: failure\n", i, (int)part[i]);
        error++;
      }
      curl_free(partp);
    }
  }
  curl_url_cleanup(urlp);
  return error;
}

static int urldup(void)
{
  static const char * const url[] = {
    "http://"
    "user:pwd@"
    "[2a04:4e42:e00::347%25eth0]"
    ":80"
    "/path"
    "?query"
    "#fraggie",
    "https://example.com",
    "https://user@example.com",
    "https://user.pwd@example.com",
    "https://user.pwd@example.com:1234",
    "https://example.com:1234",
    "example.com:1234",
    "https://user.pwd@example.com:1234/path?query#frag",
    NULL
  };
  CURLU *copy = NULL;
  char *h_str = NULL, *copy_str = NULL;
  CURLU *h = curl_url();
  int i;

  if(!h)
    goto err;

  for(i = 0; url[i]; i++) {
    CURLUcode rc = curl_url_set(h, CURLUPART_URL, url[i], CURLU_GUESS_SCHEME);
    if(rc)
      goto err;
    copy = curl_url_dup(h);

    rc = curl_url_get(h, CURLUPART_URL, &h_str, 0);
    if(rc)
      goto err;

    rc = curl_url_get(copy, CURLUPART_URL, &copy_str, 0);
    if(rc)
      goto err;

    if(strcmp(h_str, copy_str)) {
      curl_mprintf("Original:  %s\nParsed:    %s\nCopy:      %s\n",
                   url[i], h_str, copy_str);
      goto err;
    }
    curl_free(copy_str);
    curl_free(h_str);
    curl_url_cleanup(copy);
    copy_str = NULL;
    h_str = NULL;
    copy = NULL;
  }
  curl_url_cleanup(h);
  return 0;
err:
  curl_free(copy_str);
  curl_free(h_str);
  curl_url_cleanup(copy);
  curl_url_cleanup(h);
  return 1;
}

static int test_api_errors(void)
{
  CURLU *u = curl_url();
  char *p = NULL;
  CURLUcode rc;
  if(!u)
    return 1;

  /* NULL handle */
  rc = curl_url_get(NULL, CURLUPART_URL, &p, 0);
  if(rc != CURLUE_BAD_HANDLE)
    return 1;

  rc = curl_url_set(NULL, CURLUPART_URL, "http://example.com", 0);
  if(rc != CURLUE_BAD_HANDLE)
    return 1;

  if(curl_url_dup(NULL))
    return 4;

  /* NULL part pointer */
  rc = curl_url_get(u, CURLUPART_URL, NULL, 0);
  if(rc != CURLUE_BAD_PARTPOINTER)
    return 2;

  /* Unknown part */
  /* NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange) */
  rc = curl_url_get(u, (CURLUPart)12345, &p, 0);
  if(rc != CURLUE_UNKNOWN_PART)
    return 3;

  curl_url_cleanup(u);
  return 0;
}

struct guessscheme1560 {
  const char *url;
  bool expectedfail; /* the URL should fail to parse */
  unsigned int setflags;
  const char *scheme;
  unsigned int getflags;
};

static int test_scheme_guess(void)
{
  const struct guessscheme1560 g[] = {
    { "https://example.com", FALSE, 0, "https", 0 },
    { "example.com", TRUE, 0, NULL, 0 },
    { "example.com", FALSE, CURLU_GUESS_SCHEME, "http", 0 },
    { "ftp.example.com:22", FALSE, CURLU_GUESS_SCHEME, "ftp", 0 },
    { "ftp.example.com/foo", FALSE, CURLU_GUESS_SCHEME,
      NULL, CURLU_NO_GUESS_SCHEME },
    { "dict.example.com:33", FALSE, CURLU_GUESS_SCHEME, "dict", 0 },
    { "dict.example.com/bar", FALSE, CURLU_GUESS_SCHEME,
      NULL, CURLU_NO_GUESS_SCHEME },
    { "ldap.example.com#none", FALSE, CURLU_GUESS_SCHEME, "ldap", 0 },
    { "ldap.example.com?special", FALSE, CURLU_GUESS_SCHEME,
      NULL, CURLU_NO_GUESS_SCHEME },
    { "smtp.example.com?hey#ho", FALSE, CURLU_GUESS_SCHEME, "smtp", 0 },
    { "smtp.example.com:99/moo", FALSE, CURLU_GUESS_SCHEME,
      NULL, CURLU_NO_GUESS_SCHEME },
    { "pop3.example.com:100#foobar", FALSE, CURLU_GUESS_SCHEME, "pop3", 0 },
    { "pop3.example.com:101?gg", FALSE, CURLU_GUESS_SCHEME,
      NULL, CURLU_NO_GUESS_SCHEME },
    { "example.com", FALSE, CURLU_GUESS_SCHEME, NULL, CURLU_NO_GUESS_SCHEME },
    { "https://example.com", FALSE, CURLU_GUESS_SCHEME,
      "https", CURLU_NO_GUESS_SCHEME },
    { "foobar://example.com", FALSE,
      CURLU_GUESS_SCHEME|CURLU_NON_SUPPORT_SCHEME,
      "foobar", CURLU_NO_GUESS_SCHEME },
    { "foobar://example.com", FALSE, CURLU_NON_SUPPORT_SCHEME,
      "foobar", CURLU_NO_GUESS_SCHEME },
    { "foobar://example.com", FALSE, CURLU_NON_SUPPORT_SCHEME, "foobar", 0 },
  };
  int error = 0;
  unsigned int i;
  for(i = 0; i < CURL_ARRAYSIZE(g) && !error; i++) {
    CURLU *u = curl_url();
    char *schemep = NULL;
    if(u) {
      int rc = curl_url_set(u, CURLUPART_URL, g[i].url, g[i].setflags);
      if(!rc) {
        rc = curl_url_get(u, CURLUPART_SCHEME, &schemep, g[i].getflags);
        if(!rc && !schemep) {
          curl_mfprintf(stderr, "%u: returned success but no scheme\n", i);
          error++;
        }
        else if(rc && schemep) {
          curl_mfprintf(stderr, "%u: returned error but with scheme\n", i);
          error++;
        }
      }
      else if(!g[i].expectedfail) {
        curl_mfprintf(stderr, "%u: URL parsing failed unexpectedly\n", i);
        error++;
      }
    }
    if(!schemep && g[i].scheme) {
      curl_mfprintf(stderr, "%u: got no scheme when %s was expected\n", i,
                    g[i].scheme);
      error++;
    }
    else if(schemep && !g[i].scheme) {
      curl_mfprintf(stderr, "%u: got scheme %s when none was expected\n", i,
                    schemep);
      error++;
    }
    else if(schemep && g[i].scheme && strcmp(schemep, g[i].scheme)) {
      curl_mfprintf(stderr, "%u: got scheme %s when %s was expected\n", i,
                    schemep, g[i].scheme);
      error++;
    }
    curl_free(schemep);
    curl_url_cleanup(u);
  }
  return error;
}

static CURLcode test_lib1560(const char *URL)
{
  bool has_utf8 = !!getenv("CURL_TEST_HAVE_CODESET_UTF8");

  (void)URL;
  if(has_utf8 && set_idn())
    return (CURLcode)14;

  if(test_scheme_guess())
    return (CURLcode)13;

  if(test_api_errors())
    return (CURLcode)12;

  if(urldup())
    return (CURLcode)11;

  if(setget_parts(has_utf8))
    return (CURLcode)10;

  if(get_url(has_utf8))
    return (CURLcode)3;

  if(huge())
    return (CURLcode)9;

  if(get_nothing())
    return (CURLcode)7;

  if(scopeid())
    return (CURLcode)6;

  if(append())
    return (CURLcode)5;

  if(set_url())
    return (CURLcode)1;

  if(set_parts())
    return (CURLcode)2;

  if(get_parts(has_utf8))
    return (CURLcode)4;

  if(clear_url())
    return (CURLcode)8;

  curl_mprintf("success\n");
  return CURLE_OK;
}
