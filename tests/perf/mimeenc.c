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
#include "first.h"
#include "rh.h"

#if defined(HAVE_SOCKETPAIR) && defined(AF_UNIX) && \
  !defined(CURL_DISABLE_MIME) && !defined(CURL_DISABLE_HTTP)

static const char mimeenc_ok[] =
  "HTTP/1.1 200 OK\r\n"
  "Content-Length: 0\r\n"
  "\r\n";

/* Drive a single MIME POST over the local socket pair while draining the
   server end and sending a 200 OK once libcurl finishes uploading. */
static int mimeenc_one_xfer(CURLM *multi, CURL *curl, struct respctx *ctx,
                            size_t *wire_bytes)
{
  static char drain[65536];
  int still_running = 1;
  bool resp_sent = FALSE;
  size_t total = 0;
  CURLMcode mres;
  struct CURLMsg *msg;
  int left;
  CURLcode res = CURLE_OK;

  mres = curl_multi_add_handle(multi, curl);
  if(mres) {
    curl_mfprintf(stderr, "curl_multi_add_handle() failed: %s\n",
                  curl_multi_strerror(mres));
    return 1;
  }

  while(still_running) {
    ssize_t n;

    mres = curl_multi_perform(multi, &still_running);
    if(mres) {
      curl_mfprintf(stderr, "curl_multi_perform() failed: %s\n",
                    curl_multi_strerror(mres));
      curl_multi_remove_handle(multi, curl);
      return 1;
    }

    while((n = sread(ctx->sock[1], drain, sizeof(drain))) > 0)
      total += (size_t)n;

    if(still_running && !resp_sent) {
      struct curl_waitfd ufds[8];
      unsigned int nfds = 0;
      unsigned int i;

      mres = curl_multi_waitfds(multi, ufds,
                                (unsigned int)CURL_ARRAYSIZE(ufds), &nfds);
      if(mres) {
        curl_mfprintf(stderr, "curl_multi_waitfds() failed: %s\n",
                      curl_multi_strerror(mres));
        curl_multi_remove_handle(multi, curl);
        return 1;
      }
      for(i = 0; i < nfds; i++) {
        if(ufds[i].fd == ctx->sock[0]) {
          if((ufds[i].events & CURL_WAIT_POLLIN) &&
             !(ufds[i].events & CURL_WAIT_POLLOUT)) {
            if(swrite(ctx->sock[1], mimeenc_ok, sizeof(mimeenc_ok) - 1) !=
               (ssize_t)(sizeof(mimeenc_ok) - 1)) {
              curl_mfprintf(stderr, "swrite() failed\n");
              curl_multi_remove_handle(multi, curl);
              return 1;
            }
            resp_sent = TRUE;
          }
          break;
        }
      }
    }
  }

  do {
    msg = curl_multi_info_read(multi, &left);
    if(msg && msg->msg == CURLMSG_DONE)
      res = msg->data.result;
  } while(msg);

  curl_multi_remove_handle(multi, curl);

  if(res) {
    curl_mfprintf(stderr, "transfer failed: %s\n",
                  curl_easy_strerror(res));
    return 1;
  }
  if(wire_bytes)
    *wire_bytes = total;
  return 0;
}

static int mimeenc_run_one(const char *name, const char *encoding,
                           const char *payload, size_t plen,
                           curl_off_t loops)
{
  struct respctx ctx;
  struct curltime start;
  struct curltime end;
  timediff_t us;
  long long hus;
  curl_off_t loop;
  CURLM *multi = NULL;
  CURL *curl = NULL;
  curl_mime *mime = NULL;
  curl_mimepart *part;
  struct curl_slist *hdrs = NULL;
  size_t wire_bytes = 0;
  int size = 256 * 1024;
  int rc = 0;

  memset(&ctx, 0, sizeof(ctx));
  if(CURL_SOCKETPAIR(AF_UNIX, SOCK_STREAM, 0, ctx.sock)) {
    curl_mfprintf(stderr, "socketpair() failed\n");
    return 1;
  }
  if(curlx_nonblock(ctx.sock[1], TRUE)) {
    curl_mfprintf(stderr, "curlx_nonblock() failed\n");
    rc = 1;
    goto out;
  }
  (void)setsockopt(ctx.sock[0], SOL_SOCKET, SO_SNDBUF,
                   (void *)&size, sizeof(size));
  (void)setsockopt(ctx.sock[1], SOL_SOCKET, SO_RCVBUF,
                   (void *)&size, sizeof(size));

  multi = curl_multi_init();
  curl = curl_easy_init();
  hdrs = curl_slist_append(NULL, "Expect:");
  if(!multi || !curl || !hdrs) {
    rc = 1;
    goto cleanup;
  }

  mime = curl_mime_init(curl);
  if(!mime) {
    rc = 1;
    goto cleanup;
  }
  part = curl_mime_addpart(mime);
  if(!part ||
     curl_mime_name(part, "data") ||
     curl_mime_data(part, payload, plen) ||
     curl_mime_encoder(part, encoding)) {
    curl_mfprintf(stderr, "%s: failed to configure mime part\n", name);
    rc = 1;
    goto cleanup;
  }

  curl_easy_setopt(curl, CURLOPT_URL, "http://127.0.0.1:1/");
  curl_easy_setopt(curl, CURLOPT_PROXY, "");
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
  curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);
  curl_easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, rh_opensocket);
  curl_easy_setopt(curl, CURLOPT_OPENSOCKETDATA, &ctx);
  curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, rh_sockopt);
  curl_easy_setopt(curl, CURLOPT_CLOSESOCKETFUNCTION, rh_closesocket);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, rh_write);

  /* Warmup transfer to establish connection and verify encoded output */
  if(mimeenc_one_xfer(multi, curl, &ctx, &wire_bytes) || wire_bytes <= plen) {
    curl_mfprintf(stderr, "%s: warmup transfer failed (wire=%zu)\n",
                  name, wire_bytes);
    rc = 1;
    goto cleanup;
  }

  start = curlx_now();
  for(loop = 0; loop < loops; loop++) {
    if(mimeenc_one_xfer(multi, curl, &ctx, NULL)) {
      rc = 1;
      break;
    }
  }
  end = curlx_now();
  us = curlx_timediff_us(end, start);
  hus = loop ? (long long)us * 100 / loop : 0; /* 100 times too big */
  curl_mprintf("%-8s %" CURL_FORMAT_CURL_OFF_T " loops, %lld usecs, "
               "%lld.%02lld us/loop, %lld MB/s (wire %zu B)\n",
               name, loop, (long long)us,
               hus / 100, hus % 100,
               us ? (long long)(loop * (curl_off_t)plen / us) : 0LL,
               wire_bytes);

cleanup:
  curl_easy_cleanup(curl);
  curl_mime_free(mime);
  curl_slist_free_all(hdrs);
  curl_multi_cleanup(multi);
out:
  sclose(ctx.sock[0]);
  sclose(ctx.sock[1]);
  return rc;
}

static int test_mimeenc(int argc, const char **argv)
{
  static const char sample_line[] =
    "The quick brown fox jumps over the lazy dog = 100% \xC3\xA9t\xC3\xA9 "
    "with trailing space \r\n"
    "Second line with\ttabs and normal ASCII text that wraps past "
    "seventy-six characters in quoted-printable output.\r\n";
  static char bin_payload[65536];
  static char txt_payload[65536];
  curl_off_t loops = 2000;
  size_t i;
  size_t line_len = sizeof(sample_line) - 1;
  int rc = 0;

  if(argc > 1) {
    const char *ptr = argv[1];
    curl_off_t num;
    if(!curlx_str_number(&ptr, &num, CURL_OFF_T_MAX) && !*ptr)
      loops = num;
  }

  for(i = 0; i < sizeof(bin_payload); i++)
    bin_payload[i] = (char)(unsigned char)i;

  for(i = 0; i < sizeof(txt_payload); i++)
    txt_payload[i] = sample_line[i % line_len];

  curl_global_init(CURL_GLOBAL_ALL);
  rc |= mimeenc_run_one("base64", "base64",
                        bin_payload, sizeof(bin_payload), loops);
  rc |= mimeenc_run_one("qp-text", "quoted-printable",
                        txt_payload, sizeof(txt_payload), loops);
  rc |= mimeenc_run_one("qp-bin", "quoted-printable",
                        bin_payload, sizeof(bin_payload), loops);
  curl_global_cleanup();
  return rc;
}

#else

static int test_mimeenc(int argc, const char **argv)
{
  (void)argc;
  (void)argv;
  curl_mfprintf(stderr,
                "mimeenc needs socketpair, HTTP and MIME support\n");
  return 0;
}

#endif
