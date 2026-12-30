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

#ifndef CURL_DISABLE_NETRC
#include "netrc.h"
#include "creds.h"

static CURLcode t1304_setup(struct Curl_easy **easy)
{
  CURLcode result = CURLE_OK;

  global_init(CURL_GLOBAL_ALL);
  *easy = curl_easy_init();
  if(!*easy) {
    curl_global_cleanup();
    return CURLE_OUT_OF_MEMORY;
  }
  return result;
}

static void t1304_stop(struct Curl_easy *easy)
{
  curl_easy_cleanup(easy);
  curl_global_cleanup();
}

static bool t1304_no_user(struct Curl_creds *creds)
{
  return !creds || !creds->user[0];
}

static bool t1304_no_passwd(struct Curl_creds *creds)
{
  return !creds || !creds->passwd[0];
}

/* scan the given netrc content for example.com and check the outcome */
static void t1304_scan_content(struct Curl_easy *data, const char *filename,
                               const char *content, const char *user,
                               NETRCcode expect, const char *login,
                               const char *passwd)
{
  struct store_netrc store;
  struct Curl_creds *creds = NULL;
  CURLcode result;
  NETRCcode res;

  /* Each cached file starts a fresh lexer, so an empty first literal
   * cannot rely on an allocation from a previous nonempty literal. */
  Curl_netrc_init(&store);
  result = curlx_dyn_add(&store.filebuf, content);
  fail_unless(result == CURLE_OK, "could not store netrc content");
  store.filename = curlx_strdup(filename);
  fail_unless(store.filename, "could not store netrc filename");
  if(!result && store.filename) {
    store.loaded = TRUE;
    res = Curl_netrc_scan(data, &store, "example.com", user, filename,
                          &creds);
    fail_unless(res == expect, "unexpected netrc result");
    if(expect == NETRC_OK) {
      fail_unless(creds, "credentials should have been found");
      fail_unless(!strcmp(Curl_creds_user(creds), login),
                  "unexpected login");
      fail_unless(!strcmp(Curl_creds_passwd(creds), passwd),
                  "unexpected password");
    }
    else
      fail_unless(!creds, "credentials should not have been found");
  }
  Curl_creds_unlink(&creds);
  Curl_netrc_cleanup(&store);
}

static void t1304_empty_literals(struct Curl_easy *data, const char *filename)
{
  static const struct {
    const char *content;
    NETRCcode result;
    const char *login;
    const char *passwd;
  } tests[] = {
    { "default login \"\"", NETRC_OK, "", "" },
    { "default password \"\"", NETRC_OK, "", "" },
    { "default login \"\" password secret", NETRC_OK, "", "secret" },
    { "default password \"\" login admin", NETRC_OK, "admin", "" },
    { "default login \"\" password \"\"", NETRC_OK, "", "" },
    { "machine \"\" login ignored password ignored",
      NETRC_NO_MATCH, NULL, NULL },
    { "machine \"\" login ignored password ignored\n"
      "machine example.com login admin password passwd",
      NETRC_OK, "admin", "passwd" },
    { "machine example.com login \"\" password \"\"", NETRC_OK, "", "" }
  };
  size_t i;

  for(i = 0; i < CURL_ARRAYSIZE(tests); ++i)
    t1304_scan_content(data, filename, tests[i].content, NULL,
                       tests[i].result, tests[i].login, tests[i].passwd);
}

static void t1304_first_pair(struct Curl_easy *data, const char *filename)
{
  static const struct {
    const char *content;
    const char *user;
    NETRCcode result;
    const char *login;
    const char *passwd;
  } tests[] = {
    /* a keyword without value takes the next "machine" as value, the
     * following entry must not replace what the matching one provided */
    { "machine example.com login admin password passwd # the account\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine example.com login admin password passwd # the login\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine example.com login admin password passwd # the password\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine example.com login admin password passwd account\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine example.com login admin password passwd account\n"
      "machine other.example login other password secret",
      "admin", NETRC_OK, "admin", "passwd" },
    { "machine example.com login admin password passwd account\n"
      "machine other.example login other password secret",
      "other", NETRC_NO_MATCH, NULL, NULL },
    /* an account without a value must not consume the next entry's keyword
     * or merge the following entry into the current one */
    { "machine example.com login admin account\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "admin", "" },
    { "machine example.com login admin account\n"
      "machine other.example login other password secret",
      "admin", NETRC_NO_MATCH, NULL, NULL },
    { "machine example.com login admin account\n"
      "machine other.example login other password secret",
      "other", NETRC_NO_MATCH, NULL, NULL },
    { "machine example.com password passwd account\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "", "passwd" },
    { "machine example.com account\n"
      "machine other.example login other password secret",
      NULL, NETRC_NO_MATCH, NULL, NULL },
    { "machine example.com login admin account\n"
      "default login other password secret",
      NULL, NETRC_OK, "admin", "" },
    { "machine example.com login admin account\n"
      "macdef init\n"
      "login other password secret\n\n",
      NULL, NETRC_OK, "admin", "" },
    { "machine other.example login other account\n"
      "machine example.com login admin password secret",
      NULL, NETRC_OK, "admin", "secret" },
    { "machine example.com login admin account acct1 password passwd",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine example.com login admin account \"machine\" password passwd",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine example.com login admin account",
      NULL, NETRC_OK, "admin", "" },
    { "machine example.com login admin password\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "admin", "machine" },
    /* the first login and password pair of an entry is used */
    { "machine example.com login admin password passwd"
      " login other password secret",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine example.com password passwd login admin"
      " password secret login other",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine example.com login admin password passwd"
      " login bob password secret\n"
      "machine example.com login other password third",
      "other", NETRC_OK, "other", "third" },
    /* a comment ends at the end of the line */
    { "machine example.com login admin # the account\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "admin", "" },
    { "machine example.com login admin # the account\n"
      "machine other.example login other password secret",
      "admin", NETRC_NO_MATCH, NULL, NULL },
    { "machine example.com password passwd # the account\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "", "passwd" },
    { "machine example.com # login other password secret\n"
      "  login admin # password secret\n"
      "  password passwd",
      NULL, NETRC_OK, "admin", "passwd" },
    { "machine other.example login other password secret # machine\n"
      "example.com login admin password passwd",
      NULL, NETRC_NO_MATCH, NULL, NULL },
    { "machine example.com login admin password passwd #",
      NULL, NETRC_OK, "admin", "passwd" },
    /* not a comment when it is, or is within, a value */
    { "machine example.com login #admin password #passwd",
      NULL, NETRC_OK, "#admin", "#passwd" },
    { "machine example.com login # password pass#wd",
      NULL, NETRC_OK, "#", "pass#wd" },
    { "machine example.com account #foo login admin password pass",
      NULL, NETRC_OK, "admin", "pass" },
    { "machine example.com account # login admin password pass",
      NULL, NETRC_OK, "admin", "pass" },
    { "machine example.com login admin account #foo password pass",
      NULL, NETRC_OK, "admin", "pass" },
    { "machine example.com login admin account #foo\n"
      "machine other.example login other password secret",
      NULL, NETRC_OK, "admin", "" },
    /* two login/password pairs in one entry with a requested URL user */
    { "machine example.com login admin password first "
      "login deploy password second",
      "deploy", NETRC_OK, "deploy", "second" },
    { "machine example.com login admin password first "
      "password second login deploy",
      "deploy", NETRC_OK, "deploy", "second" },
    { "machine example.com login deploy password first "
      "login deploy password second",
      "deploy", NETRC_OK, "deploy", "first" },
    { "machine example.com login admin password first "
      "login deploy",
      "deploy", NETRC_NO_MATCH, NULL, NULL },
    { "machine example.com login admin password first "
      "password second",
      "deploy", NETRC_NO_MATCH, NULL, NULL }
  };
  size_t i;

  for(i = 0; i < CURL_ARRAYSIZE(tests); ++i)
    t1304_scan_content(data, filename, tests[i].content, tests[i].user,
                       tests[i].result, tests[i].login, tests[i].passwd);
}

static CURLcode test_unit1304(const char *arg)
{
  struct Curl_creds *cr_out = NULL;
  struct Curl_easy *data;
  NETRCcode res;
  struct store_netrc store;

  UNITTEST_BEGIN(t1304_setup(&data))

  /*
   * Test a non existent host in our netrc file.
   */
  Curl_netrc_init(&store);
  res = Curl_netrc_scan(data, &store, "test.example.com", NULL, arg, &cr_out);
  fail_unless(res == NETRC_NO_MATCH, "expected no match");
  fail_unless(!cr_out, "creds did not return NULL!");
  Curl_netrc_cleanup(&store);

  /*
   * Test a non existent login in our netrc file.
   */
  Curl_netrc_init(&store);
  res = Curl_netrc_scan(data, &store, "example.com", "me", arg, &cr_out);
  fail_unless(res == NETRC_NO_MATCH, "expected no match");
  fail_unless(t1304_no_passwd(cr_out), "password is not NULL!");
  Curl_netrc_cleanup(&store);

  /*
   * Test a non existent login and host in our netrc file.
   */
  Curl_netrc_init(&store);
  res = Curl_netrc_scan(data, &store, "test.example.com", "me", arg, &cr_out);
  fail_unless(res == NETRC_NO_MATCH, "expected no match");
  fail_unless(t1304_no_passwd(cr_out), "password is not NULL!");
  Curl_netrc_cleanup(&store);

  /*
   * Test a non existent login (substring of an existing one) in our
   * netrc file.
   */
  Curl_netrc_init(&store);
  res = Curl_netrc_scan(data, &store, "example.com", "a", arg, &cr_out);
  fail_unless(res == NETRC_NO_MATCH, "expected no match");
  fail_unless(t1304_no_passwd(cr_out), "password is not NULL!");
  Curl_netrc_cleanup(&store);

  /*
   * Test a non existent login (superstring of an existing one)
   * in our netrc file.
   */
  Curl_netrc_init(&store);
  res = Curl_netrc_scan(
    data, &store, "example.com", "administrator", arg, &cr_out);
  fail_unless(res == NETRC_NO_MATCH, "expected no match");
  fail_unless(t1304_no_passwd(cr_out), "password is not NULL!");
  Curl_netrc_cleanup(&store);

  /*
   * Test for the first existing host in our netrc file with no user
   */
  Curl_netrc_init(&store);
  res = Curl_netrc_scan(data, &store, "example.com", NULL, arg, &cr_out);
  fail_unless(res == NETRC_OK, "Host should have been found");
  fail_unless(!strncmp(Curl_creds_passwd(cr_out), "passwd", 6),
              "password should be 'passwd'");
  fail_unless(!t1304_no_user(cr_out), "returned NULL!");
  fail_unless(!strncmp(Curl_creds_user(cr_out), "admin", 5),
              "login should be 'admin'");
  Curl_netrc_cleanup(&store);

  /*
   * Test for the second existing host in our netrc file with no user
   */
  Curl_netrc_init(&store);
  res = Curl_netrc_scan(data, &store, "curl.example.com", NULL, arg, &cr_out);
  fail_unless(res == NETRC_OK, "Host should have been found");
  fail_unless(!strncmp(Curl_creds_passwd(cr_out), "none", 4),
                      "password should be 'none'");
  fail_unless(!t1304_no_user(cr_out), "returned NULL!");
  fail_unless(!strncmp(Curl_creds_user(cr_out), "none", 4),
              "login should be 'none'");
  Curl_netrc_cleanup(&store);

  /*
   * Test for the last host where we do not want to see the password
   * if the login does not match.
   */
  Curl_netrc_init(&store);
  res = Curl_netrc_scan(
    data, &store, "curl.example.com", "hilarious", arg, &cr_out);
  fail_unless(res == NETRC_NO_MATCH, "expect no match");
  fail_unless(!Curl_creds_has_passwd(cr_out), "password must be NULL");
  Curl_netrc_cleanup(&store);

  Curl_creds_unlink(&cr_out);

  t1304_empty_literals(data, arg);
  t1304_first_pair(data, arg);

  UNITTEST_END(t1304_stop(data))
}

#else

static CURLcode test_unit1304(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE
  UNITTEST_END_SIMPLE
}

#endif
