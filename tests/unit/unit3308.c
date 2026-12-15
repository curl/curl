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
#include "cookie.h"

#if !defined(CURL_DISABLE_HTTP) && !defined(CURL_DISABLE_COOKIES)

#define T3308_TAILMATCH (1U << 0)
#define T3308_SECURE    (1U << 1)
#define T3308_HTTPONLY  (1U << 2)
#define T3308_PFX_SEC   (1U << 3)
#define T3308_PFX_HOST  (1U << 4)

struct t3308_case {
  const char *desc;
  const char *header;
  const char *domain;
  const char *path;
  bool secure_origin;
  bool expect_ok;
  const char *exp_name;
  const char *exp_val;
  const char *exp_domain;
  const char *exp_path;
  unsigned int exp_flags;
};

static bool t3308_str_eq(const struct Curl_str *s, const char *expected)
{
  size_t len = curlx_strlen(s);
  if(!expected)
    return len == 0;
  if(len != strlen(expected))
    return FALSE;
  return !len || !memcmp(curlx_str(s), expected, len);
}

static unsigned int t3308_get_flags(const struct tempcookie *co)
{
  unsigned int f = 0;
  if(co->tailmatch)
    f |= T3308_TAILMATCH;
  if(co->secure)
    f |= T3308_SECURE;
  if(co->httponly)
    f |= T3308_HTTPONLY;
  if(co->prefix_secure)
    f |= T3308_PFX_SEC;
  if(co->prefix_host)
    f |= T3308_PFX_HOST;
  return f;
}

static void t3308_run_table(struct Curl_easy *data,
                            const struct t3308_case *cases,
                            size_t count)
{
  size_t i;
  for(i = 0; i < count; i++) {
    const struct t3308_case *tc = &cases[i];
    struct tempcookie co;
    bool okay = FALSE;
    CURLcode result;

    memset(&co, 0, sizeof(co));
    result = parse_cookie_header(data, &co, &okay, tc->header,
                                 tc->domain, tc->path, tc->secure_origin);
    if(result != CURLE_OK) {
      curl_mfprintf(stderr, "case '%s': unexpected error %d\n",
                    tc->desc, (int)result);
      unitfail++;
      continue;
    }
    if(okay != tc->expect_ok) {
      curl_mfprintf(stderr, "case '%s': okay=%d expected %d\n",
                    tc->desc, okay, tc->expect_ok);
      unitfail++;
      continue;
    }
    if(!okay)
      continue;

    if(!t3308_str_eq(&co.name, tc->exp_name)) {
      curl_mfprintf(stderr, "case '%s': name='%.*s' expected '%s'\n",
                    tc->desc, (int)curlx_strlen(&co.name),
                    curlx_str(&co.name) ? curlx_str(&co.name) : "",
                    tc->exp_name ? tc->exp_name : "");
      unitfail++;
    }
    if(!t3308_str_eq(&co.value, tc->exp_val)) {
      curl_mfprintf(stderr, "case '%s': value='%.*s' expected '%s'\n",
                    tc->desc, (int)curlx_strlen(&co.value),
                    curlx_str(&co.value) ? curlx_str(&co.value) : "",
                    tc->exp_val ? tc->exp_val : "");
      unitfail++;
    }
    if(!t3308_str_eq(&co.domain, tc->exp_domain)) {
      curl_mfprintf(stderr, "case '%s': domain='%.*s' expected '%s'\n",
                    tc->desc, (int)curlx_strlen(&co.domain),
                    curlx_str(&co.domain) ? curlx_str(&co.domain) : "",
                    tc->exp_domain ? tc->exp_domain : "");
      unitfail++;
    }
    if(!t3308_str_eq(&co.path, tc->exp_path)) {
      curl_mfprintf(stderr, "case '%s': path='%.*s' expected '%s'\n",
                    tc->desc, (int)curlx_strlen(&co.path),
                    curlx_str(&co.path) ? curlx_str(&co.path) : "",
                    tc->exp_path ? tc->exp_path : "");
      unitfail++;
    }
    if(t3308_get_flags(&co) != tc->exp_flags) {
      curl_mfprintf(stderr, "case '%s': flags=0x%x expected 0x%x\n"
                    "header: %s\n",
                    tc->desc, t3308_get_flags(&co), tc->exp_flags,
                    tc->header);
      unitfail++;
    }
  }
}

static void t3308_test_lengths(struct Curl_easy *data)
{
  char buf[MAX_COOKIE_LINE + 32];
  struct tempcookie co;
  bool okay;
  CURLcode result;

  /* Exact MAX_NAME (name + value = 4096) is accepted */
  buf[0] = 'a';
  buf[1] = '=';
  memset(buf + 2, 'v', MAX_NAME - 1);
  buf[MAX_NAME + 1] = '\0';
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, buf,
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay,
              "exact MAX_NAME cookie must be accepted");
  fail_unless(curlx_strlen(&co.name) == 1 &&
              curlx_strlen(&co.value) == MAX_NAME - 1,
              "exact MAX_NAME lengths must match");

  /* MAX_NAME + 1 (4097) is dropped */
  buf[0] = 'a';
  buf[1] = '=';
  memset(buf + 2, 'v', MAX_NAME);
  buf[MAX_NAME + 2] = '\0';
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, buf,
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && !okay,
              "MAX_NAME + 1 cookie must be dropped");

  /* Exact MAX_COOKIE_LINE (5000) with name+val <= MAX_NAME is accepted */
  memcpy(buf, "a=b; x=", 7);
  memset(buf + 7, 'p', MAX_COOKIE_LINE - 7);
  buf[MAX_COOKIE_LINE] = '\0';
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, buf,
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay,
              "exact MAX_COOKIE_LINE header must be accepted");
  fail_unless(t3308_str_eq(&co.name, "a") && t3308_str_eq(&co.value, "b"),
              "exact MAX_COOKIE_LINE name/value must match");

  /* MAX_COOKIE_LINE + 1 (5001) is dropped */
  memcpy(buf, "a=b; x=", 7);
  memset(buf + 7, 'p', MAX_COOKIE_LINE + 1 - 7);
  buf[MAX_COOKIE_LINE + 1] = '\0';
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, buf,
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && !okay,
              "MAX_COOKIE_LINE + 1 header must be dropped");
}

static curl_off_t t3308_cap_for(time_t now)
{
  /* Mirrors cap_expires() 400-day cap aligned to a 60-second boundary */
  const timediff_t maxage = 400 * 24 * 3600;
  timediff_t cap = now + maxage + 30;
  return (curl_off_t)((cap / 60) * 60);
}

static void t3308_test_expiry(struct Curl_easy *data)
{
  struct tempcookie co;
  bool okay;
  CURLcode result;
  time_t before, after;
  char longexp[128];

  /* Session cookie (no Expires / Max-Age) */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, "s=1",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.expires && !co.maxage,
              "session cookie must have expires=0, maxage=FALSE");

  /* Max-Age positive */
  memset(&co, 0, sizeof(co));
  before = time(NULL);
  result = parse_cookie_header(data, &co, &okay, "a=1; Max-Age=3600",
                               "example.com", "/", FALSE);
  after = time(NULL);
  fail_unless(result == CURLE_OK && okay && co.maxage,
              "Max-Age=3600 must succeed with maxage=TRUE");
  fail_unless(co.expires >= (curl_off_t)before + 3600 &&
              co.expires <= (curl_off_t)after + 3600,
              "Max-Age=3600 expires must be ~now+3600");

  /* Max-Age quoted */
  memset(&co, 0, sizeof(co));
  before = time(NULL);
  result = parse_cookie_header(data, &co, &okay, "a=1; MAX-AGE=\"120\"",
                               "example.com", "/", FALSE);
  after = time(NULL);
  fail_unless(result == CURLE_OK && okay && co.maxage,
              "quoted MAX-AGE must succeed");
  fail_unless(co.expires >= (curl_off_t)before + 120 &&
              co.expires <= (curl_off_t)after + 120,
              "quoted MAX-AGE expires must be ~now+120");

  /* Max-Age=0 expires immediately (expires=1) */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, "a=1; Max-Age=0",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && co.maxage && co.expires == 1,
              "Max-Age=0 must set expires=1");

  /* Negative Max-Age expires immediately */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, "a=1; Max-Age=-42",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && co.maxage && co.expires == 1,
              "negative Max-Age must set expires=1");

  /* Quoted negative Max-Age expires immediately */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, "a=1; Max-Age=\"-42\"",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && co.maxage && co.expires == 1,
              "quoted negative Max-Age must set expires=1");

  /* Lone minus Max-Age is ignored */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, "a=1; Max-Age=-",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage && co.expires == 0,
              "lone minus Max-Age must be ignored");

  /* Non-numeric Max-Age is ignored */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, "a=1; Max-Age=abc",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage && co.expires == 0,
              "non-numeric Max-Age must be ignored");

  /* Invalid Max-Age does not block a following Expires */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Max-Age=abc; "
                               "Expires=Wed, 21 Oct 2015 07:28:00 GMT",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage &&
              co.expires == 1445412480,
              "invalid Max-Age must not override following Expires");

  /* Empty Max-Age is ignored */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, "a=1; Max-Age=",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage && co.expires == 0,
              "empty Max-Age must be ignored");

  /* Max-Age exceeding 400 days is capped to 400 days */
  memset(&co, 0, sizeof(co));
  before = time(NULL);
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Max-Age=50000000",
                               "example.com", "/", FALSE);
  after = time(NULL);
  fail_unless(result == CURLE_OK && okay && co.maxage,
              "large Max-Age must succeed");
  if((TIME_T_MAX - (400 * 24 * 3600) - 30) > after) {
    fail_unless(co.expires >= t3308_cap_for(before) &&
                co.expires <= t3308_cap_for(after),
                "large Max-Age must be capped to 400 days");
  }

  /* Max-Age at CURL_OFF_T_MAX (would overflow now+expires) is capped */
  memset(&co, 0, sizeof(co));
  before = time(NULL);
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Max-Age=9223372036854775807",
                               "example.com", "/", FALSE);
  after = time(NULL);
  fail_unless(result == CURLE_OK && okay && co.maxage,
              "CURL_OFF_T_MAX Max-Age must succeed");
  if((TIME_T_MAX - (400 * 24 * 3600) - 30) > after) {
    fail_unless(co.expires >= t3308_cap_for(before) &&
                co.expires <= t3308_cap_for(after),
                "CURL_OFF_T_MAX Max-Age must be capped to 400 days");
  }

  /* A negative Max-Age that overflows  */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Max-Age=-9223372036854775809",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage && co.expires == 1,
              "overflowing negative Max-Age must expire immediately");

  /* Expires valid past date: Wed, 21 Oct 2015 07:28:00 GMT = 1445412480 */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage &&
              co.expires == 1445412480,
              "valid Expires date must parse to expected timestamp");

  /* Expires at epoch 0 becomes 1 (not session cookie 0) */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage && co.expires == 1,
              "epoch 0 Expires must be bumped to 1");

  /* Expires far in future is capped to 400 days */
  memset(&co, 0, sizeof(co));
  before = time(NULL);
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; EXPIRES=Thu, 01 Jan 2099 00:00:00 GMT",
                               "example.com", "/", FALSE);
  after = time(NULL);
  fail_unless(result == CURLE_OK && okay && !co.maxage,
              "far-future Expires must succeed");
  if((TIME_T_MAX - (400 * 24 * 3600) - 30) > after) {
    fail_unless(co.expires >= t3308_cap_for(before) &&
                co.expires <= t3308_cap_for(after),
                "far-future Expires must be capped to 400 days");
  }

  /* Invalid Expires is ignored (remains session cookie) */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, "a=1; Expires=not-a-date",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage && co.expires == 0,
              "invalid Expires must be ignored");

  /* Overlong Expires (>= MAX_DATE_LENGTH = 80) is ignored */
  memcpy(longexp, "a=1; Expires=", 13);
  memset(longexp + 13, 'x', 85);
  longexp[98] = '\0';
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay, longexp,
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && !co.maxage && co.expires == 0,
              "overlong Expires must be ignored");

  /* Max-Age takes priority over a following Expires */
  memset(&co, 0, sizeof(co));
  before = time(NULL);
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Max-Age=600; "
                               "Expires=Wed, 21 Oct 2015 07:28:00 GMT",
                               "example.com", "/", FALSE);
  after = time(NULL);
  fail_unless(result == CURLE_OK && okay && co.maxage,
              "Max-Age before Expires must set maxage=TRUE");
  fail_unless(co.expires >= (curl_off_t)before + 600 &&
              co.expires <= (curl_off_t)after + 600,
              "Max-Age must beat following Expires");

  /* Max-Age takes priority over a preceding Expires */
  memset(&co, 0, sizeof(co));
  before = time(NULL);
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; "
                               "Max-Age=600",
                               "example.com", "/", FALSE);
  after = time(NULL);
  fail_unless(result == CURLE_OK && okay && co.maxage,
              "Max-Age after Expires must set maxage=TRUE");
  fail_unless(co.expires >= (curl_off_t)before + 600 &&
              co.expires <= (curl_off_t)after + 600,
              "Max-Age must beat preceding Expires");

  /* Multiple Expires: last valid wins */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; "
                               "Expires=Thu, 22 Oct 2015 07:28:00 GMT",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && co.expires == 1445498880,
              "last valid Expires must win");

  /* Multiple Max-Age: last wins */
  memset(&co, 0, sizeof(co));
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Max-Age=3600; Max-Age=0",
                               "example.com", "/", FALSE);
  fail_unless(result == CURLE_OK && okay && co.maxage && co.expires == 1,
              "last Max-Age must win");
}

static void t3308_test_invalid_maxage(struct Curl_easy *data)
{
  static const struct {
    const char *header;
    curl_off_t expires;
    bool maxage;
  } cases[] = {
    { "a=1; Max-Age=12,34", 0, FALSE },
    { "a=1; Max-Age=99999999999999999999junk", 0, FALSE },
    { "a=1; Max-Age=-99999999999999999999junk", 0, FALSE },
    { "a=1; Max-Age=\"99999999999999999999", 0, FALSE },
    { "a=1; Max-Age=0; Max-Age=60junk", 1, TRUE },
    { "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=bad",
      1445412480, FALSE }
  };
  struct tempcookie co;
  bool okay;
  CURLcode result;
  time_t before, after;
  size_t i;

  for(i = 0; i < CURL_ARRAYSIZE(cases); ++i) {
    memset(&co, 0, sizeof(co));
    result = parse_cookie_header(data, &co, &okay, cases[i].header,
                                 "example.com", "/", FALSE);
    fail_unless(result == CURLE_OK && okay &&
                co.expires == cases[i].expires &&
                !!co.maxage == !!cases[i].maxage, cases[i].header);
  }

  memset(&co, 0, sizeof(co));
  before = time(NULL);
  result = parse_cookie_header(data, &co, &okay,
                               "a=1; Max-Age=600; Max-Age=60junk",
                               "example.com", "/", FALSE);
  after = time(NULL);
  fail_unless(result == CURLE_OK && okay && co.maxage &&
              co.expires >= (curl_off_t)before + 600 &&
              co.expires <= (curl_off_t)after + 600,
              "invalid Max-Age must preserve the preceding Max-Age");
}

static void t3308_test_positive_maxage_overflow(struct Curl_easy *data)
{
  static const char * const headers[] = {
    "a=1; Max-Age=99999999999999999999",
    "a=1; Max-Age=\"99999999999999999999\""
  };
  size_t i;

  for(i = 0; i < CURL_ARRAYSIZE(headers); ++i) {
    struct tempcookie co;
    bool okay;
    CURLcode result;
    time_t before, after;
    memset(&co, 0, sizeof(co));
    before = time(NULL);
    result = parse_cookie_header(data, &co, &okay, headers[i],
                                 "example.com", "/", FALSE);
    after = time(NULL);
    fail_unless(result == CURLE_OK && okay && co.maxage, headers[i]);
    if((TIME_T_MAX - (400 * 24 * 3600) - 30) > after) {
      fail_unless(co.expires >= t3308_cap_for(before) &&
                  co.expires <= t3308_cap_for(after), headers[i]);
    }
  }
}

static void t3308_stop(CURL *easy)
{
  curl_easy_cleanup(easy);
  curl_global_cleanup();
}

#endif /* !CURL_DISABLE_HTTP && !CURL_DISABLE_COOKIES */

static CURLcode test_unit3308(const char *arg)
{
#if !defined(CURL_DISABLE_HTTP) && !defined(CURL_DISABLE_COOKIES)
  static const struct t3308_case cases[] = {
    /* Basic valid cookies & whitespace / delimiter handling */
    { "basic", "foo=bar", "example.com", "/dir/page.html", FALSE,
      TRUE, "foo", "bar", "example.com", "/dir", 0 },
    { "empty value", "foo=", "example.com", "/", FALSE,
      TRUE, "foo", "", "example.com", "/", 0 },
    { "equals in value", "tok=a=b=c==", "example.com", "/", FALSE,
      TRUE, "tok", "a=b=c==", "example.com", "/", 0 },
    { "spaces trimmed", "   foo   =   bar   ;  Path = /a/b/ ; HttpOnly  ",
      "example.com", "/", FALSE,
      TRUE, "foo", "bar", "example.com", "/a/b", T3308_HTTPONLY },
    { "quoted value with comma", "msg=\"hello, world\"", "example.com", "/",
      FALSE, TRUE, "msg", "\"hello, world\"", "example.com", "/", 0 },
    { "leading tabs", "\tfoo=\tbar", "example.com", "/", FALSE,
      TRUE, "foo", "bar", "example.com", "/", 0 },
    { "trailing tabs", "foo\t=bar\t; HttpOnly\t", "example.com", "/", FALSE,
      TRUE, "foo", "bar", "example.com", "/", T3308_HTTPONLY },
    { "trailing space and tab", "foo \t = \t bar \t ", "example.com", "/",
      FALSE, TRUE, "foo", "bar", "example.com", "/", 0 },
    { "trailing semicolon", "a=b;", "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/", 0 },
    { "empty attributes", "a=b;;;HttpOnly;;", "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/", T3308_HTTPONLY },
    { "stops at CRLF", "a=b; HttpOnly\r\n; Secure", "example.com", "/", TRUE,
      TRUE, "a", "b", "example.com", "/", T3308_HTTPONLY },
    { "stops at LF", "a=b\nfoo=bar", "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/", 0 },
    { "utf8 high-bit octets", "n\xc3\xa4me=v\xc3\xa5l", "example.com", "/",
      FALSE, TRUE, "n\xc3\xa4me", "v\xc3\xa5l", "example.com", "/", 0 },

    /* Invalid first pair & bad octets */
    { "empty header", "", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "spaces only", "   \t  ", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "newline only", "\r\n", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "missing equals", "justname", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "missing equals with attr", "justname; Path=/", "example.com", "/",
      FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
    { "empty name", "=value", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "spaces then equals", "   =value", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "leading semicolon", ";a=b", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "ctrl 0x01 in name", "a\x01""b=val", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "ctrl 0x1f in name", "a\x1f""b=val", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "del 0x7f in name", "a\x7f""b=val", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "ctrl 0x01 in value", "a=v\x01l", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "ctrl 0x1f in value", "a=v\x1fl", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "del 0x7f in value", "a=v\x7fl", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "embedded tab in name", "a\tb=val", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "embedded tab in value", "a=v\tal", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "embedded tab in attr name", "a=b; Pa\tth=/", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "embedded tab in attr val", "a=b; Path=/a\tb", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "ctrl in attr name", "a=b; \x02""attr=1", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
    { "ctrl in attr value", "a=b; Path=/\x07x", "example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },

    /* Cookie prefixes */
    { "__Secure- prefix", "__Secure-id=1; Secure", "example.com", "/", TRUE,
      TRUE, "__Secure-id", "1", "example.com", "/",
      T3308_PFX_SEC | T3308_SECURE },
    { "__Host- prefix", "__Host-id=1; Secure; Path=/", "example.com", "/",
      TRUE, TRUE, "__Host-id", "1", "example.com", "/",
      T3308_PFX_HOST | T3308_SECURE },
    { "__secure- lowercase not prefix", "__secure-id=1", "example.com", "/",
      TRUE, TRUE, "__secure-id", "1", "example.com", "/", 0 },
    { "__host- lowercase not prefix", "__host-id=1", "example.com", "/",
      TRUE, TRUE, "__host-id", "1", "example.com", "/", 0 },
    { "short __Host without dash", "__Host=1", "example.com", "/", TRUE,
      TRUE, "__Host", "1", "example.com", "/", 0 },
    { "short __Secure without dash", "__Secure=1", "example.com", "/", TRUE,
      TRUE, "__Secure", "1", "example.com", "/", 0 },
    { "exact __Host- name", "__Host-=1", "example.com", "/", TRUE,
      TRUE, "__Host-", "1", "example.com", "/", T3308_PFX_HOST },

    /* Secure, HttpOnly, and unknown attributes */
    { "secure rejected on non-secure origin", "a=b; Secure", "example.com",
      "/", FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
    { "secure mixed case on secure origin", "a=b; SeCuRe", "example.com", "/",
      TRUE, TRUE, "a", "b", "example.com", "/", T3308_SECURE },
    { "secure with value", "a=b; secure=yes", "example.com", "/", TRUE,
      TRUE, "a", "b", "example.com", "/", T3308_SECURE },
    { "httponly uppercase", "a=b; HTTPONLY", "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/", T3308_HTTPONLY },
    { "httponly with value", "a=b; HttpOnly=1", "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/", T3308_HTTPONLY },
    { "unknown attributes ignored",
      "a=b; SameSite=Strict; Partitioned; abcd=1; abcdef=2; abcdefg=3; "
      "abcdefgh=4",
      "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/", 0 },

    /* Path attribute and default path sanitization */
    { "explicit path", "a=b; Path=/foo/bar", "example.com", "/x/y", FALSE,
      TRUE, "a", "b", "example.com", "/foo/bar", 0 },
    { "path trailing slash stripped", "a=b; PATH=/foo/bar/", "example.com",
      "/", FALSE, TRUE, "a", "b", "example.com", "/foo/bar", 0 },
    { "path multiple trailing slashes stripped", "a=b; Path=/foo/bar///",
      "example.com", "/", FALSE, TRUE, "a", "b", "example.com", "/foo/bar",
      0 },
    { "path internal slashes kept trailing stripped",
      "a=b; Path=/foo//bar//", "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/foo//bar", 0 },
    { "path root kept", "a=b; Path=/", "example.com", "/x/y", FALSE,
      TRUE, "a", "b", "example.com", "/", 0 },
    { "path multiple slashes collapsed to root", "a=b; Path=///",
      "example.com", "/x/y", FALSE, TRUE, "a", "b", "example.com", "/", 0 },
    { "quoted path stripped", "a=b; Path=\"/foo/bar/\"", "example.com", "/",
      FALSE, TRUE, "a", "b", "example.com", "/foo/bar", 0 },
    { "quoted path multiple trailing slashes stripped",
      "a=b; Path=\"/foo/bar///\"", "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/foo/bar", 0 },
    { "quoted root path", "a=b; Path=\"/\"", "example.com", "/x/y", FALSE,
      TRUE, "a", "b", "example.com", "/", 0 },
    { "quoted multiple slashes collapsed to root", "a=b; Path=\"////\"",
      "example.com", "/x/y", FALSE, TRUE, "a", "b", "example.com", "/", 0 },
    { "relative path ignored uses default", "a=b; Path=foo/bar",
      "example.com", "/x/y", FALSE, TRUE, "a", "b", "example.com", "/x", 0 },
    { "quoted relative path ignored", "a=b; Path=\"foo/bar\"",
      "example.com", "/x/y", FALSE, TRUE, "a", "b", "example.com", "/x", 0 },
    { "unterminated double-quoted path ignored", "a=b; Path=\"", "example.com",
      "/x/y", FALSE, TRUE, "a", "b", "example.com", "/x", 0 },
    { "invalid Path after valid keeps valid",
      "a=b; Path=/first; Path=relative", "example.com", "/x/y", FALSE,
      TRUE, "a", "b", "example.com", "/first", 0 },
    { "empty Path= uses default", "a=b; Path=", "example.com", "/dir/sub/p",
      FALSE, TRUE, "a", "b", "example.com", "/dir/sub", 0 },
    { "Path without = uses default", "a=b; Path", "example.com", "/dir/p",
      FALSE, TRUE, "a", "b", "example.com", "/dir", 0 },
    { "multiple Path last wins", "a=b; Path=/first; Path=/second/",
      "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/second", 0 },
    { "default path single segment", "a=b", "example.com", "/page.html",
      FALSE, TRUE, "a", "b", "example.com", "/", 0 },
    { "default path multiple trailing slashes", "a=b", "example.com",
      "/dir///page.html", FALSE, TRUE, "a", "b", "example.com", "/dir", 0 },
    { "default path multiple leading slashes", "a=b", "example.com",
      "///page.html", FALSE, TRUE, "a", "b", "example.com", "/", 0 },
    { "default path empty string", "a=b", "example.com", "", FALSE,
      TRUE, "a", "b", "example.com", "/", 0 },
    { "default path NULL", "a=b", "example.com", NULL, FALSE,
      TRUE, "a", "b", "example.com", "/", 0 },
    { "default path no leading slash", "a=b", "example.com", "relative",
      FALSE, TRUE, "a", "b", "example.com", "/", 0 },

    /* Domain attribute, tailmatch, IPs, NULL domain */
    { "no domain attr NULL default", "a=b", NULL, "/", FALSE,
      TRUE, "a", "b", NULL, "/", 0 },
    { "exact domain match", "a=b; Domain=example.com", "example.com", "/",
      FALSE, TRUE, "a", "b", "example.com", "/", T3308_TAILMATCH },
    { "subdomain tailmatch", "a=b; Domain=example.com", "sub.example.com",
      "/", FALSE, TRUE, "a", "b", "example.com", "/", T3308_TAILMATCH },
    { "leading dot stripped", "a=b; Domain=.example.com", "sub.example.com",
      "/", FALSE, TRUE, "a", "b", "example.com", "/", T3308_TAILMATCH },
    { "double leading dot rejected", "a=b; Domain=..example.com",
      "example.com", "/", FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
    { "domain case-insensitive", "a=b; DOMAIN=EXAMPLE.COM",
      "sub.example.com", "/", FALSE,
      TRUE, "a", "b", "EXAMPLE.COM", "/", T3308_TAILMATCH },
    { "mismatched domain rejected", "a=b; Domain=other.com", "example.com",
      "/", FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
    { "non-dot suffix rejected", "a=b; Domain=example.com", "notexample.com",
      "/", FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
    { "more specific domain rejected", "a=b; Domain=sub.example.com",
      "example.com", "/", FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
    { "empty Domain= uses default", "a=b; Domain=", "example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/", 0 },
    { "Domain without = uses default", "a=b; Domain", "example.com", "/",
      FALSE, TRUE, "a", "b", "example.com", "/", 0 },
    { "Domain with NULL default", "a=b; Domain=example.com", NULL, "/", FALSE,
      TRUE, "a", "b", "example.com", "/", T3308_TAILMATCH },
    { "localhost domain", "a=b; Domain=localhost", "localhost", "/", FALSE,
      TRUE, "a", "b", "localhost", "/", T3308_TAILMATCH },
    { "IPv4 exact match no tailmatch", "a=b; Domain=127.0.0.1", "127.0.0.1",
      "/", FALSE, TRUE, "a", "b", "127.0.0.1", "/", 0 },
    { "IPv4 mismatch rejected", "a=b; Domain=127.0.0.2", "127.0.0.1", "/",
      FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
    { "IPv4 partial suffix rejected", "a=b; Domain=0.0.1", "127.0.0.1", "/",
      FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
    { "multiple valid domains last wins",
      "a=b; Domain=sub.example.com; Domain=example.com",
      "a.sub.example.com", "/", FALSE,
      TRUE, "a", "b", "example.com", "/", T3308_TAILMATCH },
    { "second invalid domain drops cookie",
      "a=b; Domain=example.com; Domain=evil.org",
      "sub.example.com", "/", FALSE,
      FALSE, NULL, NULL, NULL, NULL, 0 },
#ifdef USE_LIBPSL
    { "IPv6 exact match (with PSL)", "a=b; Domain=::1", "::1", "/", FALSE,
      TRUE, "a", "b", "::1", "/", 0 },
    { "TLD accepted in parser (PSL checks later)", "a=b; Domain=com",
      "example.com", "/", FALSE,
      TRUE, "a", "b", "com", "/", T3308_TAILMATCH },
#else
    { "TLD rejected without PSL", "a=b; Domain=com", "example.com", "/",
      FALSE, FALSE, NULL, NULL, NULL, NULL, 0 },
#endif
  };

  CURL *easy = NULL;
  struct Curl_easy *data;
  CURLcode result;

  UNITTEST_BEGIN_SIMPLE

  result = curl_global_init(CURL_GLOBAL_ALL);
  abort_unless(result == CURLE_OK, "curl_global_init failed");
  easy = curl_easy_init();
  abort_unless(easy, "curl_easy_init failed");
  data = (struct Curl_easy *)easy;

  t3308_run_table(data, cases, CURL_ARRAYSIZE(cases));
  t3308_test_lengths(data);
  t3308_test_expiry(data);
  t3308_test_invalid_maxage(data);
  t3308_test_positive_maxage_overflow(data);

  UNITTEST_END(t3308_stop(easy))
#else
  UNITTEST_BEGIN_SIMPLE
  UNITTEST_END_SIMPLE
#endif
}
