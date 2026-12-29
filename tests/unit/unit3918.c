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
#include "mime.h"

#if !defined(CURL_DISABLE_MIME) && (!defined(CURL_DISABLE_HTTP) || \
    !defined(CURL_DISABLE_SMTP) || !defined(CURL_DISABLE_IMAP))

struct t3918_cbctx {
  const char *data;
  size_t len;
  size_t off;
  size_t chunk;
};

static size_t t3918_read_cb(char *buf, size_t size, size_t nitems, void *arg)
{
  struct t3918_cbctx *ctx = arg;
  size_t max = size * nitems;
  size_t rem = ctx->len - ctx->off;
  if(rem > ctx->chunk)
    rem = ctx->chunk;
  if(rem > max)
    rem = max;
  if(rem)
    memcpy(buf, ctx->data + ctx->off, rem);
  ctx->off += rem;
  return rem;
}

/* Encode input via either direct curl_mime_data() (cb_chunk == 0) or
   streaming curl_mime_data_cb() (cb_chunk > 0), reading out_chunk bytes at
   a time, and compare against expected bytes. */
static void t3918_check_one(CURL *easy, const char *desc, const char *enc,
                            const char *in, size_t inlen,
                            const char *exp, size_t explen,
                            size_t out_chunk, size_t cb_chunk)
{
  curl_mime *mime;
  curl_mimepart *part;
  struct t3918_cbctx ctx;
  char out[1024];
  size_t total = 0;

  mime = curl_mime_init(easy);
  if(!mime) {
    curl_mfprintf(stderr, "%s: curl_mime_init() failed\n", desc);
    unitfail++;
    return;
  }
  part = curl_mime_addpart(mime);
  if(!part) {
    curl_mfprintf(stderr, "%s: curl_mime_addpart() failed\n", desc);
    unitfail++;
    curl_mime_free(mime);
    return;
  }

  if(!cb_chunk) {
    if(curl_mime_data(part, in, inlen) != CURLE_OK) {
      curl_mfprintf(stderr, "%s: curl_mime_data() failed\n", desc);
      unitfail++;
      curl_mime_free(mime);
      return;
    }
  }
  else {
    ctx.data = in;
    ctx.len = inlen;
    ctx.off = 0;
    ctx.chunk = cb_chunk;
    if(curl_mime_data_cb(part, (curl_off_t)inlen, t3918_read_cb,
                         NULL, NULL, &ctx) != CURLE_OK) {
      curl_mfprintf(stderr, "%s: curl_mime_data_cb() failed\n", desc);
      unitfail++;
      curl_mime_free(mime);
      return;
    }
  }
  if(curl_mime_encoder(part, enc) != CURLE_OK) {
    curl_mfprintf(stderr, "%s: curl_mime_encoder(%s) failed\n", desc, enc);
    unitfail++;
    curl_mime_free(mime);
    return;
  }
  part->flags |= MIME_BODY_ONLY;

  for(;;) {
    size_t want = out_chunk;
    size_t n;
    if(total + want > sizeof(out))
      want = sizeof(out) - total;
    n = Curl_mime_read(out + total, 1, want, part);
    if(n == (size_t)-1 || n == (size_t)-2) {
      curl_mfprintf(stderr, "%s (%s, out=%zu, cb=%zu): read status %zu\n",
                    desc, enc, out_chunk, cb_chunk, n);
      unitfail++;
      curl_mime_free(mime);
      return;
    }
    if(!n)
      break;
    total += n;
  }

  if(total != explen || (explen && memcmp(out, exp, explen))) {
    size_t k;
    curl_mfprintf(stderr,
                  "%s (%s, out=%zu, cb=%zu): got %zu bytes, expected %zu\n",
                  desc, enc, out_chunk, cb_chunk, total, explen);
    for(k = 0; k < total && k < explen; k++) {
      if(out[k] != exp[k]) {
        curl_mfprintf(stderr, "  first diff at %zu: got 0x%02x exp 0x%02x\n",
                      k, (unsigned char)out[k], (unsigned char)exp[k]);
        break;
      }
    }
    unitfail++;
  }

  curl_mime_free(mime);
}

static void t3918_check(CURL *easy, const char *desc, const char *enc,
                        const char *in, size_t inlen,
                        const char *exp, size_t explen)
{
  static const size_t out_chunks[] = { 6, 7, 78, 1024 };
  static const size_t cb_chunks[] = { 0, 1, 57, 256 };
  size_t oi;
  size_t ci;

  for(ci = 0; ci < CURL_ARRAYSIZE(cb_chunks); ci++) {
    for(oi = 0; oi < CURL_ARRAYSIZE(out_chunks); oi++) {
      t3918_check_one(easy, desc, enc, in, inlen, exp, explen,
                      out_chunks[oi], cb_chunks[ci]);
    }
  }
}

#define CHECK_STR(desc, enc, in, exp) \
  t3918_check(easy, desc, enc, in, sizeof(in) - 1, exp, sizeof(exp) - 1)

/* 57-byte input and its exact 76-character base64 encoding. */
#define B64_IN57 \
  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstu"
#define B64_OUT76                                                       \
  "MDEyMzQ1Njc4OUFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaYWJjZGVmZ2hpamtsbW5v"\
  "cHFyc3R1"

static void t3918_test_base64(CURL *easy)
{
  char allbytes[256];
  size_t i;
  static const char exp256[] =
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1"
    "Njc4\r\n"
    "OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1u"
    "b3Bx\r\n"
    "cnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaan"
    "qKmq\r\n"
    "q6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g"
    "4eLj\r\n"
    "5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7/P3+/w==";

  CHECK_STR("b64-empty", "base64", "", "");
  CHECK_STR("b64-1", "base64", "M", "TQ==");
  CHECK_STR("b64-2", "base64", "Ma", "TWE=");
  CHECK_STR("b64-3", "base64", "Man", "TWFu");

  /* Exact 57 bytes: single full 76-char line with no trailing CRLF. */
  CHECK_STR("b64-57", "base64", B64_IN57, B64_OUT76);
  /* 58 and 59 bytes: full 76-char line via fast path + CRLF + padding. */
  CHECK_STR("b64-58", "base64", B64_IN57 "v", B64_OUT76 "\r\ndg==");
  CHECK_STR("b64-59", "base64", B64_IN57 "vw", B64_OUT76 "\r\ndnc=");
  /* Exact 114 bytes (2 full lines, no trailing CRLF) and 115 bytes. */
  CHECK_STR("b64-114", "base64", B64_IN57 B64_IN57,
            B64_OUT76 "\r\n" B64_OUT76);
  CHECK_STR("b64-115", "base64", B64_IN57 B64_IN57 "x",
            B64_OUT76 "\r\n" B64_OUT76 "\r\neA==");

  for(i = 0; i < sizeof(allbytes); i++)
    allbytes[i] = (char)(unsigned char)i;
  t3918_check(easy, "b64-all256", "base64", allbytes, sizeof(allbytes),
              exp256, sizeof(exp256) - 1);
}

/* 73-byte ASCII prefix for testing columns 73..76 in quoted-printable. */
#define QP_A73 \
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

static void t3918_test_qp(CURL *easy)
{
  char hi26[26];
  size_t i;
  static const char exp_hi26[] =
    "=80=81=82=83=84=85=86=87=88=89=8A=8B=8C=8D=8E=8F=90=91=92=93=94=95=96"
    "=97=98=\r\n=99";

  CHECK_STR("qp-empty", "quoted-printable", "", "");

  /* SWAR long ASCII line wrapping at column 75. */
  CHECK_STR("qp-wrap80", "quoted-printable",
            QP_A73 "bcdefgh",
            QP_A73 "bc=\r\ndefgh");

  /* Exact column 76 at EOF and before CRLF: no soft line break. */
  CHECK_STR("qp-col76-eof", "quoted-printable",
            QP_A73 "bcd",
            QP_A73 "bcd");
  CHECK_STR("qp-col76-crlf", "quoted-printable",
            QP_A73 "bcd\r\nnext",
            QP_A73 "bcd\r\nnext");
  CHECK_STR("qp-col77", "quoted-printable",
            QP_A73 "bcde",
            QP_A73 "bc=\r\nde");

  /* Escaped byte at columns 73, 74, 75 with and without following CRLF. */
  CHECK_STR("qp-esc-col73-crlf", "quoted-printable",
            QP_A73 "=\r\nok",
            QP_A73 "=3D\r\nok");
  CHECK_STR("qp-esc-col73-cont", "quoted-printable",
            QP_A73 "=x",
            QP_A73 "=\r\n=3Dx");
  CHECK_STR("qp-esc-col74-crlf", "quoted-printable",
            QP_A73 "b=\r\n",
            QP_A73 "b=\r\n=3D\r\n");
  CHECK_STR("qp-esc-col75", "quoted-printable",
            QP_A73 "bc=",
            QP_A73 "bc=\r\n=3D");

  /* Trailing space/tab before CRLF, before lone CR, at EOF, and mid-line. */
  CHECK_STR("qp-trail-ws", "quoted-printable",
            "abc \r\ndef\t\r\nend ",
            "abc=20\r\ndef=09\r\nend=20");
  CHECK_STR("qp-trail-tab-eof", "quoted-printable", "end\t", "end=09");
  CHECK_STR("qp-ws-lone-cr", "quoted-printable",
            "sp \rnext\t\rok",
            "sp =0Dnext\t=0Dok");
  CHECK_STR("qp-mid-tab-swar", "quoted-printable",
            "0123456789abcdef\tghijklmnopqrstuvwxyz0123456789",
            "0123456789abcdef\tghijklmnopqrstuvwxyz0123456789");
  CHECK_STR("qp-sp-col73-crlf", "quoted-printable",
            QP_A73 " \r\n",
            QP_A73 "=20\r\n");
  CHECK_STR("qp-sp-col74-crlf", "quoted-printable",
            QP_A73 "b \r\n",
            QP_A73 "b=\r\n=20\r\n");
  CHECK_STR("qp-sp-col75-crlf", "quoted-printable",
            QP_A73 "bc \r\n",
            QP_A73 "bc=\r\n=20\r\n");
  CHECK_STR("qp-sp-col75-cont", "quoted-printable",
            QP_A73 "bc x",
            QP_A73 "bc=\r\n x");

  /* CRLF, lone CR, lone LF, and CR-CRLF at column 73. */
  CHECK_STR("qp-crlf-pairs", "quoted-printable", "\r\n\r\n", "\r\n\r\n");
  CHECK_STR("qp-cr-crlf", "quoted-printable", "\r\r\n", "=0D\r\n");
  CHECK_STR("qp-lone-lf-cr", "quoted-printable", "\r\n\n\r", "\r\n=0A=0D");
  CHECK_STR("qp-cr-crlf-col73", "quoted-printable",
            QP_A73 "\r\r\n",
            QP_A73 "=0D\r\n");

  /* Control bytes, '=', DEL, and high-byte binary run (4-byte unroll +
     soft line break after 25 escaped bytes = column 75). */
  CHECK_STR("qp-ctrl-bin", "quoted-printable",
            "\x00\x01\x02\x03\x08\x0A\x0B\x0C\x1F\x3D\x7F\xFF",
            "=00=01=02=03=08=0A=0B=0C=1F=3D=7F=FF");
  for(i = 0; i < sizeof(hi26); i++)
    hi26[i] = (char)(unsigned char)(0x80 + i);
  t3918_check(easy, "qp-hi26", "quoted-printable", hi26, sizeof(hi26),
              exp_hi26, sizeof(exp_hi26) - 1);

  /* Mixed UTF-8, '=', tab, trailing space, and CRLF. */
  CHECK_STR("qp-mixed", "quoted-printable",
            "caf\xC3\xA9 = 100%\twith space \r\nline2",
            "caf=C3=A9 =3D 100%\twith space=20\r\nline2");
}

static void t3918_test_7bit_and_binary(CURL *easy)
{
  curl_mime *mime;
  curl_mimepart *part;
  char out[32];
  size_t n;

  CHECK_STR("7bit-ascii", "7bit", "Hello, world!\r\n", "Hello, world!\r\n");
  CHECK_STR("binary-raw", "binary", "\x00\x01\x7F\x80\xFF",
            "\x00\x01\x7F\x80\xFF");

  /* Direct-data 7bit must reject bytes >= 0x80 with READ_ERROR. */
  mime = curl_mime_init(easy);
  if(!mime) {
    unitfail++;
    return;
  }
  part = curl_mime_addpart(mime);
  if(!part ||
     curl_mime_data(part, "ok\x80", 3) != CURLE_OK ||
     curl_mime_encoder(part, "7bit") != CURLE_OK) {
    unitfail++;
    curl_mime_free(mime);
    return;
  }
  part->flags |= MIME_BODY_ONLY;
  n = Curl_mime_read(out, 1, sizeof(out), part);
  fail_unless(n == 2 && !memcmp(out, "ok", 2), "7bit prefix mismatch");
  n = Curl_mime_read(out, 1, sizeof(out), part);
  fail_unless(n == (size_t)-1, "7bit high byte did not fail");
  curl_mime_free(mime);
}

#undef CHECK_STR
#undef B64_IN57
#undef B64_OUT76
#undef QP_A73

static CURLcode t3918_setup(void)
{
  CURLcode result = CURLE_OK;
  global_init(CURL_GLOBAL_ALL);
  return result;
}

static void t3918_stop(CURL *easy)
{
  if(easy)
    curl_easy_cleanup(easy);
  curl_global_cleanup();
}

static CURLcode test_unit3918(const char *arg)
{
  CURL *easy = NULL;
  (void)arg;

  UNITTEST_BEGIN(t3918_setup())

  easy = curl_easy_init();
  abort_unless(easy, "curl_easy_init()");

  t3918_test_base64(easy);
  t3918_test_qp(easy);
  t3918_test_7bit_and_binary(easy);

  UNITTEST_END(t3918_stop(easy))
}

#else /* mime disabled */

static CURLcode test_unit3918(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE
  puts("nothing to do when mime is disabled");
  UNITTEST_END_SIMPLE
}

#endif
