/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | |  _ \| |
 *                            | (__| |_| |  _ \| |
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
 * SPDX-License-Identifier: curl
 *
 ***************************************************************************/
#include "unitcheck.h"

#if defined(USE_WOLFSSL) && !defined(CURL_DISABLE_VERBOSE_STRINGS)
#include "urldata.h"
#include "cfilters.h"
#include "curl_trc.h"
#include "vtls/wolfssl.h"
#include "vtls/vtls.h"
#include "vtls/vtls_int.h"
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfio.h>

static bool t2643_send_error;
static bool t2643_read_after_error;
static bool t2643_fatal_recv;
static bool t2643_write_failed;
static bool t2643_read_failed;
static bool t2643_fail_writes;
static bool t2643_fail_reads;
static unsigned int t2643_writes_after_read_fail;

static bool t2643_contains(const char *buf, size_t size, const char *text)
{
  size_t i, len = strlen(text);
  for(i = 0; i + len <= size; i++) {
    if(!memcmp(buf + i, text, len))
      return TRUE;
  }
  return FALSE;
}

/* The post-send read trace detects wolfSSL_read() even if wolfSSL returns
 * without doing I/O. The initial probe read has a different trace message. */
static int t2643_debug(CURL *handle, curl_infotype type, char *buf,
                       size_t size, void *userptr)
{
  (void)handle;
  (void)userptr;
  if(type == CURLINFO_TEXT && size) {
    if(t2643_contains(buf, size, "SSL shutdown, ignore send error:"))
      t2643_send_error = TRUE;
    if(t2643_contains(buf, size, "SSL shutdown, error:"))
      t2643_read_after_error = TRUE;
    if(t2643_contains(buf, size, "SSL shutdown, fatal recv before send:"))
      t2643_fatal_recv = TRUE;
  }
  return 0;
}

/* In-memory transport for the client/server pair, with fault injection on
 * the client side only. The server side always forwards. */
#define T2643_PIPE_SIZE 65536

struct t2643_buf {
  unsigned char data[T2643_PIPE_SIZE];
  size_t len; /* bytes stored */
  size_t off; /* bytes consumed */
};

struct t2643_end {
  struct t2643_buf *in;  /* read from here */
  struct t2643_buf *out; /* write here */
  bool is_client;
};

static int t2643_io_recv(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
  struct t2643_end *end = ctx;
  struct t2643_buf *in = end->in;
  size_t avail, n;
  (void)ssl;
  if(t2643_fail_reads && end->is_client) {
    t2643_read_failed = TRUE;
    return WOLFSSL_CBIO_ERR_GENERAL;
  }
  avail = in->len - in->off;
  if(!avail)
    return WOLFSSL_CBIO_ERR_WANT_READ;
  n = avail < (size_t)sz ? avail : (size_t)sz;
  memcpy(buf, in->data + in->off, n);
  in->off += n;
  if(in->off == in->len)
    in->off = in->len = 0;
  return (int)n;
}

static int t2643_io_send(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
  struct t2643_end *end = ctx;
  struct t2643_buf *out = end->out;
  (void)ssl;
  if(t2643_fail_writes && end->is_client) {
    t2643_write_failed = TRUE;
    return WOLFSSL_CBIO_ERR_GENERAL;
  }
  if(t2643_fail_reads && end->is_client)
    t2643_writes_after_read_fail++;
  if(out->len + (size_t)sz > sizeof(out->data))
    return WOLFSSL_CBIO_ERR_WANT_WRITE; /* never expected in this test */
  memcpy(out->data + out->len, buf, (size_t)sz);
  out->len += (size_t)sz;
  return sz;
}

/* Advance one peer of the in-memory handshake, accepting blocked I/O. */
static bool t2643_handshake_step(WOLFSSL *ssl, bool client)
{
  int rc, error;
  if(client)
    rc = wolfSSL_connect(ssl);
  else
    rc = wolfSSL_accept(ssl);
  if(rc == 1)
    return TRUE;
  error = wolfSSL_get_error(ssl, rc);
  return error == WOLFSSL_ERROR_WANT_READ ||
         error == WOLFSSL_ERROR_WANT_WRITE;
}

/* Set up a client/server pair over the in-memory transport and run the
 * handshake. The transport buffers live in the caller's frame. */
static bool t2643_handshake(const char *arg, WOLFSSL **pclient,
                            WOLFSSL **pserver,
                            struct t2643_buf *c2s, struct t2643_buf *s2c,
                            struct t2643_end *client_end,
                            struct t2643_end *server_end)
{
  WOLFSSL_CTX *client_ctx = NULL, *server_ctx = NULL;
  WOLFSSL *client = NULL, *server = NULL;
  int i;

  memset(c2s, 0, sizeof(*c2s));
  memset(s2c, 0, sizeof(*s2c));
  client_ctx = wolfSSL_CTX_new(wolfTLS_client_method());
  server_ctx = wolfSSL_CTX_new(wolfTLS_server_method());
  if(!client_ctx || !server_ctx)
    goto fail;
  wolfSSL_CTX_set_verify(client_ctx, WOLFSSL_VERIFY_NONE, NULL);
  if(!arg ||
     wolfSSL_CTX_use_certificate_file(server_ctx, arg,
                                      WOLFSSL_FILETYPE_PEM) != 1 ||
     wolfSSL_CTX_use_PrivateKey_file(server_ctx, arg,
                                     WOLFSSL_FILETYPE_PEM) != 1)
    goto fail;
  wolfSSL_CTX_SetIORecv(client_ctx, t2643_io_recv);
  wolfSSL_CTX_SetIOSend(client_ctx, t2643_io_send);
  wolfSSL_CTX_SetIORecv(server_ctx, t2643_io_recv);
  wolfSSL_CTX_SetIOSend(server_ctx, t2643_io_send);
  client = wolfSSL_new(client_ctx);
  server = wolfSSL_new(server_ctx);
  if(!client || !server)
    goto fail;
  client_end->in = s2c;
  client_end->out = c2s;
  client_end->is_client = TRUE;
  server_end->in = c2s;
  server_end->out = s2c;
  server_end->is_client = FALSE;
  wolfSSL_SetIOReadCtx(client, client_end);
  wolfSSL_SetIOWriteCtx(client, client_end);
  wolfSSL_SetIOReadCtx(server, server_end);
  wolfSSL_SetIOWriteCtx(server, server_end);
  for(i = 0; i < 100 &&
      (!wolfSSL_is_init_finished(client) ||
       !wolfSSL_is_init_finished(server)); i++) {
    if(!t2643_handshake_step(client, TRUE) ||
       !t2643_handshake_step(server, FALSE))
      goto fail;
  }
  if(!wolfSSL_is_init_finished(client) ||
     !wolfSSL_is_init_finished(server))
    goto fail;

  wolfSSL_CTX_free(client_ctx);
  wolfSSL_CTX_free(server_ctx);
  *pclient = client;
  *pserver = server;
  return TRUE;

fail:
  wolfSSL_free(client);
  wolfSSL_free(server);
  wolfSSL_CTX_free(client_ctx);
  wolfSSL_CTX_free(server_ctx);
  return FALSE;
}
#endif

static CURLcode test_unit2643(const char *arg)
{
#if defined(USE_WOLFSSL) && !defined(CURL_DISABLE_VERBOSE_STRINGS)
  CURL *easy = NULL;
  WOLFSSL *client = NULL, *server = NULL;
  struct t2643_buf c2s, s2c;
  struct t2643_end client_end, server_end;
  struct wssl_ctx backend;
  struct ssl_connect_data connssl;
  struct connectdata connection;
  struct Curl_cfilter cf;
  struct Curl_cftype cft;
  CURLcode result;
  bool done = FALSE;

  UNITTEST_BEGIN_SIMPLE
  global_init(CURL_GLOBAL_ALL);
  easy = curl_easy_init();
  abort_unless(easy, "curl_easy_init");
  curl_easy_setopt(easy, CURLOPT_VERBOSE, 1L);
  curl_easy_setopt(easy, CURLOPT_DEBUGFUNCTION, t2643_debug);
  t2643_send_error = t2643_read_after_error = t2643_fatal_recv = FALSE;
  t2643_write_failed = t2643_read_failed = FALSE;
  t2643_fail_writes = t2643_fail_reads = FALSE;
  t2643_writes_after_read_fail = 0;

  /* Phase A: fail the close_notify write. The shutdown send fails with a
   * terminal error, so no wolfSSL_read() may follow it. */
  abort_unless(t2643_handshake(arg, &client, &server, &c2s, &s2c,
                               &client_end, &server_end),
               "TLS handshake complete (phase A)");
  /* Leave the read side connected but fail the close_notify write. */
  t2643_fail_writes = TRUE;

  /* Give the backend shutdown entry point a minimal filter context with the
   * established client SSL object. Enable its trace for the assertions. */
  memset(&backend, 0, sizeof(backend));
  memset(&connssl, 0, sizeof(connssl));
  memset(&connection, 0, sizeof(connection));
  memset(&cf, 0, sizeof(cf));
  cft = Curl_cft_ssl;
  cft.log_level = CURL_LOG_LVL_INFO;
  backend.ssl = client;
  connssl.backend = &backend;
  connssl.ssl_impl = &Curl_ssl_wolfssl;
  cf.cft = &cft;
  cf.ctx = &connssl;
  Curl_cfchain_init(&connection.chain, &connection, TRUE);
  Curl_cfchain_add(&connection.chain, &cf);
  result = Curl_ssl_wolfssl.shut_down(&cf, easy, TRUE, &done);
  /* Check that the write failure reached the terminal path and that the
   * post-send read path was not entered. */
  fail_unless(result == CURLE_RECV_ERROR, "shutdown result after fatal send");
  fail_unless(t2643_write_failed, "close_notify write failed");
  fail_unless(t2643_send_error, "shutdown send error was terminal");
  fail_unless(!t2643_read_after_error, "no read after terminal error");

  /* Phase B: fresh handshake, then fail the probe read. The shutdown probe
   * fails with a terminal error, so no close_notify may be sent. */
  wolfSSL_free(client);
  wolfSSL_free(server);
  client = server = NULL;
  t2643_fail_writes = FALSE;
  t2643_fail_reads = FALSE;
  t2643_writes_after_read_fail = 0;
  abort_unless(t2643_handshake(arg, &client, &server, &c2s, &s2c,
                               &client_end, &server_end),
               "TLS handshake complete (phase B)");
  /* Leave the write side connected but fail the probe read. */
  t2643_fail_reads = TRUE;
  memset(&backend, 0, sizeof(backend));
  memset(&connssl, 0, sizeof(connssl));
  memset(&connection, 0, sizeof(connection));
  memset(&cf, 0, sizeof(cf));
  cft = Curl_cft_ssl;
  cft.log_level = CURL_LOG_LVL_INFO;
  backend.ssl = client;
  connssl.backend = &backend;
  connssl.ssl_impl = &Curl_ssl_wolfssl;
  cf.cft = &cft;
  cf.ctx = &connssl;
  Curl_cfchain_init(&connection.chain, &connection, TRUE);
  Curl_cfchain_add(&connection.chain, &cf);
  done = FALSE;
  result = Curl_ssl_wolfssl.shut_down(&cf, easy, TRUE, &done);
  fail_unless(result == CURLE_OK, "best-effort shutdown");
  fail_unless(t2643_read_failed, "probe read failed");
  fail_unless(t2643_fatal_recv, "shutdown probe error was terminal");
  fail_unless(t2643_writes_after_read_fail == 0,
              "no close_notify sent after fatal recv");
  fail_unless(done, "shutdown finished after fatal recv");
  /* !checksrc! disable CLOSEBRACE 1 */
  }
unit_test_abort:
  wolfSSL_free(client);
  wolfSSL_free(server);
  curl_easy_cleanup(easy);
  curl_global_cleanup();
  return (CURLcode)unitfail;
#else
  (void)arg;
  return CURLE_OK;
#endif
}
