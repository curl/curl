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
#include "escape.h"

/* Produce a hex copy of the input for later printing.
 *
 * len is always the real length; len == 0 yields an empty string.
 * Output that does not fit ends with "..." */
static void hexstr(char *buf, size_t buflen, const char *in, size_t len)
{
  size_t i;
  size_t pos = 0;

  buf[0] = 0;
  for(i = 0; i < len && (pos + 7) < buflen; i++) {
    pos += curl_msnprintf(buf + pos, buflen - pos, "%s%02x",
                          i ? " " : "", (unsigned int)(unsigned char)in[i]);
  }
  /* handle long strings */
  if(i < len)
    curl_msnprintf(buf + pos, buflen - pos, "...");
}

static CURLcode test_unit1731(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE

  struct testcase {
    const char *in;         /* the string to decode */
    size_t inlen;           /* its length, 0 means use strlen() */
    const char *out;        /* expected output bytes, compared using outlen */
    size_t outlen;          /* expected output length */
    enum urlreject reject;  /* which input bytes to reject */
    CURLcode result;        /* expected return code of test */
  };

#define INIT_OUTLEN ((size_t)-1) /* Magic outlen for testing */

  static const struct testcase tests[] = {

    /*                                      */
    /* Basic code coverage, no escape codes */
    /*                                      */

    /* REJECT_NADA, no length set */
    { "abc", 0, "abc", 3, REJECT_NADA, CURLE_OK },
    /* REJECT_NADA, length set */
    { "lmn", 3, "lmn", 3, REJECT_NADA, CURLE_OK },
    /* REJECT_NADA, empty string */
    { "", 0, "", 0, REJECT_NADA, CURLE_OK },
    /* REJECT_CTRL, but no control chars to reject */
    { "def", 0, "def", 3, REJECT_CTRL, CURLE_OK },
    /* REJECT_CTRL, give it a control char to reject */
    { "gh\tjk", 0, NULL, INIT_OUTLEN, REJECT_CTRL, CURLE_URL_MALFORMAT },
    /* REJECT_ZERO, but no zeros to reject */
    { "ghi", 0, "ghi", 3, REJECT_ZERO, CURLE_OK },
    /* REJECT_ZERO, give it a zero to reject */
    { "j\0k", 3, NULL, INIT_OUTLEN, REJECT_ZERO, CURLE_URL_MALFORMAT },
    /* REJECT_NADA, long string */
    { "abcdefghijklmnopqrstuvwxyz", 0, "abcdefghijklmnopqrstuvwxyz", 26,
      REJECT_NADA, CURLE_OK },

    /*                                        */
    /* Basic code coverage, with escape codes */
    /*                                        */

    /* REJECT_NADA, single and double '%' */
    { "%", 0, "%", 1, REJECT_NADA, CURLE_OK },
    { "%%", 0, "%%", 2, REJECT_NADA, CURLE_OK },
    /* REJECT_NADA, triple % */
    { "%%%", 0, "%%%", 3, REJECT_NADA, CURLE_OK },
    /* REJECT_NADA, normal escape */
    { "%20", 0, " ", 1, REJECT_NADA, CURLE_OK },
    /* REJECT_NADA, trailing escape */
    { "a%20", 0, "a ", 2, REJECT_NADA, CURLE_OK },
    /* REJECT_NADA, NUL passed through */
    { "a\0b", 3, "a\0b", 3, REJECT_NADA, CURLE_OK },
    /* REJECT_CTRL, bad byte */
    { "%\t", 0, NULL, INIT_OUTLEN, REJECT_CTRL, CURLE_URL_MALFORMAT },
    /* REJECT_ZERO, bad byte */
    { "%\0", 2, NULL, INIT_OUTLEN, REJECT_ZERO, CURLE_URL_MALFORMAT },
    /* REJECT_NADA, '%' then NUL, no room for an escape */
    { "%\0", 2, "%\0", 2, REJECT_NADA, CURLE_OK },

    /*                                              */
    /* Exercise the different areas of the hextable */
    /*                                              */

    { "%00abc", 0, "\0abc", 4, REJECT_NADA, CURLE_OK },
    { "%\6\7abc", 0, "%\6\7abc", 6, REJECT_NADA, CURLE_OK },
    { "%2cabc", 0, ",abc", 4, REJECT_NADA, CURLE_OK },
    { "%2dabc", 0, "-abc", 4, REJECT_NADA, CURLE_OK },
    { "%2eabc", 0, ".abc", 4, REJECT_NADA, CURLE_OK },
    { "%2fabc", 0, "/abc", 4, REJECT_NADA, CURLE_OK },
    { "%30abc", 0, "0abc", 4, REJECT_NADA, CURLE_OK },
    { "%39abc", 0, "9abc", 4, REJECT_NADA, CURLE_OK },
    { "%3aabc", 0, ":abc", 4, REJECT_NADA, CURLE_OK },
    { "%40abc", 0, "@abc", 4, REJECT_NADA, CURLE_OK },
    { "%41abc", 0, "Aabc", 4, REJECT_NADA, CURLE_OK },
    { "%46abc", 0, "Fabc", 4, REJECT_NADA, CURLE_OK },
    { "%47abc", 0, "Gabc", 4, REJECT_NADA, CURLE_OK },
    { "%5aabc", 0, "Zabc", 4, REJECT_NADA, CURLE_OK },
    { "%5babc", 0, "[abc", 4, REJECT_NADA, CURLE_OK },
    { "%5eabc", 0, "^abc", 4, REJECT_NADA, CURLE_OK },
    { "%5fabc", 0, "_abc", 4, REJECT_NADA, CURLE_OK },
    { "%60abc", 0, "`abc", 4, REJECT_NADA, CURLE_OK },
    { "%61abc", 0, "aabc", 4, REJECT_NADA, CURLE_OK },
    { "%66abc", 0, "fabc", 4, REJECT_NADA, CURLE_OK },
    { "%67abc", 0, "gabc", 4, REJECT_NADA, CURLE_OK },
    { "%7aabc", 0, "zabc", 4, REJECT_NADA, CURLE_OK },
    { "%7babc", 0, "{abc", 4, REJECT_NADA, CURLE_OK },
    { "%7dabc", 0, "}abc", 4, REJECT_NADA, CURLE_OK },
    { "%7eabc", 0, "~abc", 4, REJECT_NADA, CURLE_OK },
    { "%7fabc", 0, "\177abc", 4, REJECT_NADA, CURLE_OK },
    { "%80", 0, "\x80", 1, REJECT_NADA, CURLE_OK },
    { "%ff", 0, "\xff", 1, REJECT_NADA, CURLE_OK },

    /*                                       */
    /* Hex digit boundaries: upper and lower */
    /* case digits, and chars just outside   */
    /* 0-9, a-f, and A-F                     */
    /*                                       */

    { "%4A%4a", 0, "JJ", 2, REJECT_NADA, CURLE_OK },
    { "%aB", 0, "\xab", 1, REJECT_NADA, CURLE_OK },
    { "%FF", 0, "\xff", 1, REJECT_NADA, CURLE_OK },
    { "%0/", 0, "%0/", 3, REJECT_NADA, CURLE_OK },
    { "%/0", 0, "%/0", 3, REJECT_NADA, CURLE_OK },
    { "%0:", 0, "%0:", 3, REJECT_NADA, CURLE_OK },
    { "%0G", 0, "%0G", 3, REJECT_NADA, CURLE_OK },
    { "%0g", 0, "%0g", 3, REJECT_NADA, CURLE_OK },
    { "%0`", 0, "%0`", 3, REJECT_NADA, CURLE_OK },
    { "%0@", 0, "%0@", 3, REJECT_NADA, CURLE_OK },

    /*                                       */
    /* REJECT_CTRL: control chars below 0x20 */
    /* are refused, 0x7f and 0x80+ pass      */
    /*                                       */

    { "%00abc", 0, NULL, INIT_OUTLEN, REJECT_CTRL, CURLE_URL_MALFORMAT },
    { "%00%00bc", 0, NULL, INIT_OUTLEN, REJECT_CTRL, CURLE_URL_MALFORMAT },
    { "%\6\7abc", 0, NULL, INIT_OUTLEN, REJECT_CTRL, CURLE_URL_MALFORMAT },
    { "%1f", 0, NULL, INIT_OUTLEN, REJECT_CTRL, CURLE_URL_MALFORMAT },
    { "%0a", 0, NULL, INIT_OUTLEN, REJECT_CTRL, CURLE_URL_MALFORMAT },
    { "%2c%2dabc", 0, ",-abc", 5, REJECT_CTRL, CURLE_OK },
    { "%7f", 0, "\177", 1, REJECT_CTRL, CURLE_OK },
    { "%80", 0, "\x80", 1, REJECT_CTRL, CURLE_OK },
    { "\x80", 0, "\x80", 1, REJECT_CTRL, CURLE_OK },
    { "%ff", 0, "\xff", 1, REJECT_CTRL, CURLE_OK },
    { "\xff", 0, "\xff", 1, REJECT_CTRL, CURLE_OK },
    { "", 0, "", 0, REJECT_CTRL, CURLE_OK },
    { "%0\t", 0, NULL, INIT_OUTLEN, REJECT_CTRL, CURLE_URL_MALFORMAT },
    /* raw DEL passes */
    { "\177", 0, "\177", 1, REJECT_CTRL, CURLE_OK },

    /*                                          */
    /* REJECT_ZERO: only a zero byte is refused */
    /*                                          */

    { "%00abc", 0, NULL, INIT_OUTLEN, REJECT_ZERO, CURLE_URL_MALFORMAT },
    { "abc%00", 0, NULL, INIT_OUTLEN, REJECT_ZERO, CURLE_URL_MALFORMAT },
    { "%\6\7abc", 0, "%\6\7abc", 6, REJECT_ZERO, CURLE_OK },
    { "%2c%2dabc", 0, ",-abc", 5, REJECT_ZERO, CURLE_OK },
    { "%", 0, "%", 1, REJECT_ZERO, CURLE_OK },
    { "", 0, "", 0, REJECT_ZERO, CURLE_OK },
    /* other ctrl chars pass */
    { "%1f", 0, "\037", 1, REJECT_ZERO, CURLE_OK },

    /*                                  */
    /* Throw some invalid escapes at it */
    /*                                  */

    { "%4", 0, "%4", 2, REJECT_NADA, CURLE_OK },
    { "%%41", 0, "%A", 2, REJECT_NADA, CURLE_OK },
    { "%zz", 0, "%zz", 3, REJECT_NADA, CURLE_OK },
    { "%zz", 0, "%zz", 3, REJECT_CTRL, CURLE_OK },
    { "%4", 0, "%4", 2, REJECT_CTRL, CURLE_OK },
    { "%zz", 0, "%zz", 3, REJECT_ZERO, CURLE_OK },
    { "%4", 0, "%4", 2, REJECT_ZERO, CURLE_OK },

    /*                             */
    /* Tinker with explicit length */
    /*                             */

    { "abcdef", 3, "abc", 3, REJECT_NADA, CURLE_OK },
    { "%41%42", 3, "A", 1, REJECT_NADA, CURLE_OK },
    { "%41", 2, "%4", 2, REJECT_NADA, CURLE_OK },
    { "%41", 1, "%", 1, REJECT_NADA, CURLE_OK },
    /* escape cut short by inlen, zero mode */
    { "a%00", 3, "a%0", 3, REJECT_ZERO, CURLE_OK },
    /* complete escape ending exactly at inlen decodes to a NUL */
    { "%00", 3, "\0", 1, REJECT_NADA, CURLE_OK },
    /* would be rejected if complete, but inlen cuts it short */
    { "%0a", 2, "%0", 2, REJECT_CTRL, CURLE_OK }
  };

  size_t i; /* loop control variable */

  /* Data returned from call to Curl_urldecode */
  char *out;
  size_t outlen;
  CURLcode result;

  char sentinel;   /* Used to initialize the out string */
  char hex[64];    /* Used to print the input string */
  char hexout[64]; /* Used to print the returned string */

  for(i = 0; i < CURL_ARRAYSIZE(tests); i++) {

    /* Initialize the outputs in case any subsequent test paths
     * skip any writes to these values */
    out = &sentinel;
    outlen = INIT_OUTLEN;
    hexstr(hex, sizeof(hex), tests[i].in,
           tests[i].inlen ? tests[i].inlen : strlen(tests[i].in));

    /* Exercise the code under test */
    result = Curl_urldecode(tests[i].in, tests[i].inlen,
                            &out, &outlen,
                            tests[i].reject);

    /* Check the returned result code */
    if(result != tests[i].result) {
      curl_mprintf("Curl_urldecode test %zu: returned %d, expected %d "
                   "(in=[%s], inlen=%zu, reject=%d)\n",
                   i, (int)result, (int)tests[i].result,
                   hex, tests[i].inlen, (int)tests[i].reject);
      fail("unexpected result code");
    }
    else if(result == CURLE_OK) {
      /* If we got CURLE_OK back, let's look deeper */
      if(out[outlen]) {
        curl_mprintf("Curl_urldecode test %zu: output is not terminated "
                     "(in=[%s], inlen=%zu, reject=%d)\n",
                     i, hex,
                     tests[i].inlen, (int)tests[i].reject);
        fail("output not null-terminated");
      }
      else if(outlen != tests[i].outlen) {
        curl_mprintf("Curl_urldecode test %zu: returned length %zu, "
                     "expected %zu "
                     "(in=[%s], inlen=%zu, reject=%d)\n",
                     i, outlen, tests[i].outlen,
                     hex, tests[i].inlen, (int)tests[i].reject);
        fail("unexpected output length");
      }
      else if(memcmp(out, tests[i].out, outlen)) {
        hexstr(hexout, sizeof(hexout), out, outlen);
        curl_mprintf("Curl_urldecode test %zu: returned unexpected data [%s] "
                     "(in=[%s], inlen=%zu, reject=%d)\n",
                     i, hexout, hex, tests[i].inlen, (int)tests[i].reject);
        fail("unexpected output data");
      }
    }
    else {
      /* Hitting the error path */
      /* the output string pointer should not be set */
      if(out) {
        curl_mprintf("Curl_urldecode test %zu: left the output set "
                     "(in=[%s], inlen=%zu, reject=%d)\n",
                     i,
                     hex, tests[i].inlen, (int)tests[i].reject);
        fail("output not NULL after failure");
      }
      /* And the outlen we passed in should be untouched */
      else if(outlen != INIT_OUTLEN) {
        curl_mprintf("Curl_urldecode test %zu: output len set to %zu\n",
                     i, outlen);
        fail("outlen updated after failure");
      }
    }

    /* Free up the memory */
    if(out && out != &sentinel) {
      curlx_free(out);
    }

  } /* end for loop */

  /*
   * Check the path where we don't pass in a spot for the olen,
   * everything should work the same, just no olen set
   */

  out = &sentinel;

  /* Exercise the code under test, note the NULL for the olen */
  result = Curl_urldecode("123", 0, &out, NULL, REJECT_NADA);

  /* Check the results */

  if(result != CURLE_OK) {
    curl_mprintf("Optional olen test: returned %d, expected %d\n",
                 (int)result, (int)CURLE_OK);
    fail("unexpected result code");
  }
  else if(out[3]) {
    curl_mprintf("Optional olen test: output is not terminated, "
                 "%x\n",
                 (unsigned int)(unsigned char)out[3]);
    fail("output not null-terminated");
  }
  else if(memcmp(out, "123", 3)) {
    curl_mprintf("Optional olen test, should have gotten an output string\n");
    fail("unexpected output data");
  }

  /* Free up the memory */
  if(out && out != &sentinel) {
    curlx_free(out);
  }

  UNITTEST_END_SIMPLE
}
