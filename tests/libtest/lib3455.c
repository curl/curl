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

/*
 * Regression test for PR #24664 / issue #24660:
 * OpenSSL: retry SSL_shutdown() when close_notify blocks with
 * SSL_ERROR_WANT_WRITE.
 *
 * Drives an FTPS upload over local socketpairs against an in-process OpenSSL
 * server. The server throttles reads on the data socket so the client's send
 * buffer is full when the final upload chunk completes and libcurl initiates
 * TLS shutdown on the data connection. Once the server drains the socket,
 * libcurl must retry SSL_shutdown() and deliver close_notify so the server
 * finishes with 226 instead of timing out without close_notify.
 */

#if defined(USE_OPENSSL) && !defined(CURL_DISABLE_FTP) && \
  defined(HAVE_SOCKETPAIR) && defined(AF_UNIX) && !defined(_WIN32)

#include <openssl/ssl.h>
#include <openssl/err.h>

struct t3455_ctx {
  curl_socket_t ctrl_sv[2];
  curl_socket_t data_sv[2];
  int sock_count;
  size_t uploaded;
  int hit_backpressure;
  int extra_chunks_after_bp;
  int upload_eof;
};

static int t3455_set_nonblock(curl_socket_t fd)
{
  int flags = fcntl(fd, F_GETFL, 0);
  if(flags < 0)
    return -1;
  return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static curl_socket_t t3455_opensock_cb(void *clientp, curlsocktype purpose,
                                       struct curl_sockaddr *address)
{
  struct t3455_ctx *ctx = (struct t3455_ctx *)clientp;
  (void)purpose;
  (void)address;

  ctx->sock_count++;
  if(ctx->sock_count == 1)
    return ctx->ctrl_sv[0];
  return ctx->data_sv[0];
}

static int t3455_sockopt_cb(void *clientp, curl_socket_t curlfd,
                            curlsocktype purpose)
{
  (void)clientp;
  (void)curlfd;
  (void)purpose;
  return CURL_SOCKOPT_ALREADY_CONNECTED;
}

static int t3455_closesock_cb(void *clientp, curl_socket_t item)
{
  struct t3455_ctx *ctx = (struct t3455_ctx *)clientp;
  if(item == ctx->ctrl_sv[0])
    ctx->ctrl_sv[0] = CURL_SOCKET_BAD;
  else if(item == ctx->data_sv[0])
    ctx->data_sv[0] = CURL_SOCKET_BAD;
  sclose(item);
  return 0;
}

static size_t t3455_read_cb(char *ptr, size_t size, size_t nmemb,
                            void *userdata)
{
  struct t3455_ctx *ctx = (struct t3455_ctx *)userdata;
  size_t max = size * nmemb;
  size_t chunk;

  if(ctx->hit_backpressure) {
    if(ctx->extra_chunks_after_bp <= 0) {
      ctx->upload_eof = 1;
      return 0;
    }
    ctx->extra_chunks_after_bp--;
  }
  else if(ctx->uploaded >= 4 * 1024 * 1024) {
    ctx->upload_eof = 1;
    return 0;
  }

  chunk = 64;
  if(chunk > max)
    chunk = max;
  memset(ptr, 'X', chunk);
  ctx->uploaded += chunk;
  return chunk;
}

static size_t t3455_feed_ssl(curl_socket_t fd, BIO *rbio,
                             size_t max_bytes, int *eof_out)
{
  char buf[4096];
  size_t fed = 0;

  while(fed < max_bytes) {
    size_t want = max_bytes - fed;
    ssize_t n;
    if(want > sizeof(buf))
      want = sizeof(buf);
    n = sread(fd, buf, want);
    if(n > 0) {
      BIO_write(rbio, buf, (int)n);
      fed += (size_t)n;
    }
    else if(n == 0) {
      *eof_out = 1;
      break;
    }
    else {
      break;
    }
  }
  return fed;
}

static void t3455_flush_ssl(curl_socket_t fd, BIO *wbio)
{
  char buf[4096];

  for(;;) {
    size_t avail = BIO_pending(wbio);
    int n;
    ssize_t wn;
    if(!avail)
      break;
    if(avail > sizeof(buf))
      avail = sizeof(buf);
    n = BIO_read(wbio, buf, (int)avail);
    if(n <= 0)
      break;
    wn = swrite(fd, buf, (size_t)n);
    (void)wn;
  }
}

static void t3455_ctrl_send(curl_socket_t fd, SSL *ssl, BIO *wbio,
                            int use_tls, const char *s)
{
  size_t len = strlen(s);
  if(use_tls) {
    SSL_write(ssl, s, (int)len);
    t3455_flush_ssl(fd, wbio);
  }
  else {
    ssize_t wn = swrite(fd, s, len);
    (void)wn;
  }
}

static CURLcode test_lib3455(const char *URL)
{
  struct t3455_ctx ctx;
  SSL_CTX *sctx = NULL;
  SSL *ctrl_ssl = NULL;
  SSL *data_ssl = NULL;
  BIO *ctrl_rbio = NULL;
  BIO *ctrl_wbio = NULL;
  BIO *data_rbio = NULL;
  BIO *data_wbio = NULL;
  int ctrl_tls = 0;
  int ctrl_hs_done = 0;
  int ctrl_eof = 0;
  int data_active = 0;
  int data_hs_done = 0;
  int data_eof = 0;
  int data_done = 0;
  int data_got_close_notify = 0;
  int post_eof_ticks = 0;
  int stalled_ticks = 0;
  size_t prev_uploaded = 0;
  size_t data_bytes_received = 0;
  char cmdbuf[1024];
  size_t cmdlen = 0;
  CURLM *multi = NULL;
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;
  CURLcode xfer_result = CURLE_OK;
  int still_running = 1;
  int bufsize = 4096;
  int iter;

  memset(&ctx, 0, sizeof(ctx));
  ctx.ctrl_sv[0] = CURL_SOCKET_BAD;
  ctx.ctrl_sv[1] = CURL_SOCKET_BAD;
  ctx.data_sv[0] = CURL_SOCKET_BAD;
  ctx.data_sv[1] = CURL_SOCKET_BAD;
  ctx.extra_chunks_after_bp = 128;

  if(!libtest_arg2 || !libtest_arg3) {
    curl_mfprintf(stderr, "missing server cert/key arguments\n");
    return TEST_ERR_USAGE;
  }

  global_init(CURL_GLOBAL_ALL);

  if(CURL_SOCKETPAIR(AF_UNIX, SOCK_STREAM, 0, ctx.ctrl_sv) != 0 ||
     CURL_SOCKETPAIR(AF_UNIX, SOCK_STREAM, 0, ctx.data_sv) != 0) {
    curl_mfprintf(stderr, "socketpair() failed\n");
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  if(t3455_set_nonblock(ctx.ctrl_sv[0]) ||
     t3455_set_nonblock(ctx.ctrl_sv[1]) ||
     t3455_set_nonblock(ctx.data_sv[0]) ||
     t3455_set_nonblock(ctx.data_sv[1])) {
    curl_mfprintf(stderr, "set_nonblock() failed\n");
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  (void)setsockopt(ctx.data_sv[0], SOL_SOCKET, SO_SNDBUF,
                   &bufsize, sizeof(bufsize));
  (void)setsockopt(ctx.data_sv[1], SOL_SOCKET, SO_RCVBUF,
                   &bufsize, sizeof(bufsize));

  sctx = SSL_CTX_new(TLS_server_method());
  if(!sctx ||
     SSL_CTX_use_certificate_file(sctx, libtest_arg2,
                                  SSL_FILETYPE_PEM) != 1 ||
     SSL_CTX_use_PrivateKey_file(sctx, libtest_arg3,
                                 SSL_FILETYPE_PEM) != 1) {
    curl_mfprintf(stderr, "OpenSSL server context setup failed\n");
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  t3455_ctrl_send(ctx.ctrl_sv[1], NULL, NULL, 0, "220 Ready\r\n");

  multi_init(multi);
  easy_init(curl);

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL);
  easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
  easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
  easy_setopt(curl, CURLOPT_SSL_SESSIONID_CACHE, 0L);
  easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  easy_setopt(curl, CURLOPT_UPLOAD_BUFFERSIZE, 16384L);
  easy_setopt(curl, CURLOPT_READFUNCTION, t3455_read_cb);
  easy_setopt(curl, CURLOPT_READDATA, &ctx);
  easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, t3455_opensock_cb);
  easy_setopt(curl, CURLOPT_OPENSOCKETDATA, &ctx);
  easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, t3455_sockopt_cb);
  easy_setopt(curl, CURLOPT_CLOSESOCKETFUNCTION, t3455_closesock_cb);
  easy_setopt(curl, CURLOPT_CLOSESOCKETDATA, &ctx);
  easy_setopt(curl, CURLOPT_TIMEOUT, 4L);

  multi_add_handle(multi, curl);

  for(iter = 0; iter < 50000 && still_running; iter++) {
    CURLMcode mres = curl_multi_perform(multi, &still_running);
    if(mres) {
      curl_mfprintf(stderr, "curl_multi_perform() failed: %d\n", (int)mres);
      result = TEST_ERR_MULTI;
      goto test_cleanup;
    }

    /* Drive FTPS control connection */
    if(ctrl_tls && !ctrl_hs_done) {
      int rc;
      t3455_feed_ssl(ctx.ctrl_sv[1], ctrl_rbio, 16384, &ctrl_eof);
      rc = SSL_accept(ctrl_ssl);
      t3455_flush_ssl(ctx.ctrl_sv[1], ctrl_wbio);
      if(rc == 1)
        ctrl_hs_done = 1;
    }
    else {
      char *eol;
      ssize_t n;
      if(ctrl_tls) {
        t3455_feed_ssl(ctx.ctrl_sv[1], ctrl_rbio, 16384, &ctrl_eof);
        n = SSL_read(ctrl_ssl, cmdbuf + cmdlen,
                     (int)(sizeof(cmdbuf) - 1 - cmdlen));
        t3455_flush_ssl(ctx.ctrl_sv[1], ctrl_wbio);
      }
      else {
        n = sread(ctx.ctrl_sv[1], cmdbuf + cmdlen,
                  sizeof(cmdbuf) - 1 - cmdlen);
      }
      if(n > 0) {
        cmdlen += (size_t)n;
        cmdbuf[cmdlen] = '\0';
      }
      for(;;) {
        size_t line_len;
        eol = strstr(cmdbuf, "\r\n");
        if(!eol)
          break;
        line_len = (size_t)(eol - cmdbuf);
        *eol = '\0';
        if(!strncmp(cmdbuf, "AUTH TLS", 8)) {
          t3455_ctrl_send(ctx.ctrl_sv[1], NULL, NULL, 0,
                          "234 AUTH TLS OK\r\n");
          ctrl_ssl = SSL_new(sctx);
          ctrl_rbio = BIO_new(BIO_s_mem());
          ctrl_wbio = BIO_new(BIO_s_mem());
          if(!ctrl_ssl || !ctrl_rbio || !ctrl_wbio) {
            BIO_free(ctrl_rbio);
            BIO_free(ctrl_wbio);
            result = TEST_ERR_FAILURE;
            goto test_cleanup;
          }
          SSL_set_bio(ctrl_ssl, ctrl_rbio, ctrl_wbio);
          SSL_set_accept_state(ctrl_ssl);
          ctrl_tls = 1;
        }
        else if(!strncmp(cmdbuf, "USER ", 5))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "331 OK\r\n");
        else if(!strncmp(cmdbuf, "PASS ", 5))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "230 OK\r\n");
        else if(!strncmp(cmdbuf, "PBSZ ", 5))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "200 OK\r\n");
        else if(!strncmp(cmdbuf, "PROT ", 5))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "200 OK\r\n");
        else if(!strncmp(cmdbuf, "PWD", 3))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "257 \"/\"\r\n");
        else if(!strncmp(cmdbuf, "TYPE ", 5))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "200 OK\r\n");
        else if(!strncmp(cmdbuf, "EPSV", 4))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "229 Entering Extended Passive Mode (|||2121|)\r\n");
        else if(!strncmp(cmdbuf, "PASV", 4))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "227 Entering Passive Mode (127,0,0,1,8,73)\r\n");
        else if(!strncmp(cmdbuf, "STOR ", 5)) {
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "150 Opening data connection\r\n");
          data_ssl = SSL_new(sctx);
          data_rbio = BIO_new(BIO_s_mem());
          data_wbio = BIO_new(BIO_s_mem());
          if(!data_ssl || !data_rbio || !data_wbio) {
            BIO_free(data_rbio);
            BIO_free(data_wbio);
            result = TEST_ERR_FAILURE;
            goto test_cleanup;
          }
          SSL_set_bio(data_ssl, data_rbio, data_wbio);
          SSL_set_accept_state(data_ssl);
          data_active = 1;
        }
        else if(!strncmp(cmdbuf, "QUIT", 4))
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "221 Bye\r\n");
        else
          t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                          "200 OK\r\n");
        cmdlen -= line_len + 2;
        memmove(cmdbuf, eol + 2, cmdlen + 1);
      }
    }

    /* Drive FTPS data connection */
    if(data_active && !data_done) {
      if(!data_hs_done) {
        int rc;
        t3455_feed_ssl(ctx.data_sv[1], data_rbio, 16384, &data_eof);
        rc = SSL_accept(data_ssl);
        t3455_flush_ssl(ctx.data_sv[1], data_wbio);
        if(rc == 1)
          data_hs_done = 1;
      }
      else if(!ctx.hit_backpressure) {
        /* Hold off draining data_sv[1] until the client's upload stalls on a
           full socket send buffer. */
        if(ctx.uploaded > 0 && ctx.uploaded == prev_uploaded) {
          stalled_ticks++;
          if(stalled_ticks >= 3)
            ctx.hit_backpressure = 1;
        }
        else {
          prev_uploaded = ctx.uploaded;
          stalled_ticks = 0;
        }
      }
      else {
        size_t chunk = 0;
        char buf[16384];

        if(!ctx.upload_eof || data_bytes_received < ctx.uploaded) {
          /* Drain in small steps so the buffer stays full when the last
             chunk completes and SSL_shutdown() is first attempted. */
          chunk = 64;
        }
        else {
          post_eof_ticks++;
          if(post_eof_ticks > 2)
            chunk = 65536;
        }

        if(chunk)
          t3455_feed_ssl(ctx.data_sv[1], data_rbio, chunk, &data_eof);

        for(;;) {
          int n = SSL_read(data_ssl, buf, (int)sizeof(buf));
          int err;
          if(n > 0) {
            data_bytes_received += (size_t)n;
            continue;
          }
          err = SSL_get_error(data_ssl, n);
          if(n == 0 && err == SSL_ERROR_ZERO_RETURN) {
            data_got_close_notify = 1;
            SSL_shutdown(data_ssl);
            t3455_flush_ssl(ctx.data_sv[1], data_wbio);
            sclose(ctx.data_sv[1]);
            ctx.data_sv[1] = CURL_SOCKET_BAD;
            data_done = 1;
            t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                            "226 Transfer complete\r\n");
            break;
          }
          if(data_eof && !BIO_pending(data_rbio)) {
            sclose(ctx.data_sv[1]);
            ctx.data_sv[1] = CURL_SOCKET_BAD;
            data_done = 1;
            t3455_ctrl_send(ctx.ctrl_sv[1], ctrl_ssl, ctrl_wbio, ctrl_tls,
                            "426 Failure reading network stream\r\n");
            break;
          }
          break;
        }

        if(post_eof_ticks > 5 && !data_done)
          (void)curl_multi_poll(multi, NULL, 0, 10, NULL);
      }
    }
  }

  {
    struct CURLMsg *msg;
    int msgs_left;
    for(;;) {
      msg = curl_multi_info_read(multi, &msgs_left);
      if(!msg)
        break;
      if(msg->msg == CURLMSG_DONE)
        xfer_result = msg->data.result;
    }
  }

  if(!ctx.hit_backpressure) {
    curl_mfprintf(stderr, "did not observe socket send backpressure\n");
    result = TEST_ERR_FAILURE;
  }
  else if(xfer_result != CURLE_OK) {
    curl_mfprintf(stderr, "FTPS upload failed: %d (%s), close_notify=%d\n",
                  (int)xfer_result, curl_easy_strerror(xfer_result),
                  data_got_close_notify);
    result = xfer_result;
  }
  else if(!data_got_close_notify) {
    curl_mfprintf(stderr, "server did not receive TLS close_notify\n");
    result = TEST_ERR_FAILURE;
  }
  else if(data_bytes_received != ctx.uploaded) {
    curl_mfprintf(stderr, "byte count mismatch: received %zu, uploaded %zu\n",
                  data_bytes_received, ctx.uploaded);
    result = TEST_ERR_FAILURE;
  }
  else {
    curl_mprintf("close_notify received\n");
  }

test_cleanup:
  if(multi && curl)
    curl_multi_remove_handle(multi, curl);
  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  if(data_ssl)
    SSL_free(data_ssl);
  if(ctrl_ssl)
    SSL_free(ctrl_ssl);
  if(sctx)
    SSL_CTX_free(sctx);
  if(ctx.data_sv[0] != CURL_SOCKET_BAD)
    sclose(ctx.data_sv[0]);
  if(ctx.data_sv[1] != CURL_SOCKET_BAD)
    sclose(ctx.data_sv[1]);
  if(ctx.ctrl_sv[0] != CURL_SOCKET_BAD)
    sclose(ctx.ctrl_sv[0]);
  if(ctx.ctrl_sv[1] != CURL_SOCKET_BAD)
    sclose(ctx.ctrl_sv[1]);
  curl_global_cleanup();

  return result;
}
#else
static CURLcode test_lib3455(const char *URL)
{
  (void)URL;
  return CURLE_OK;
}
#endif
