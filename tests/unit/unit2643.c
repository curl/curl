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

#ifdef USE_OPENSSL
#include "urldata.h"
#include "cfilters.h"
#include "vtls/openssl.h"
#include "vtls/vtls.h"
#include "vtls/vtls_int.h"
#include <openssl/err.h>
#endif

#if defined(USE_OPENSSL) && \
  (!defined(OPENSSL_NO_TLS1_2) || \
   (defined(TLS1_3_VERSION) && !defined(OPENSSL_NO_TLS1_3)))

static bool t2643_block_writes;

/* Forward traffic and retry flags to the BIO pair, but report a retryable
 * write failure while t2643_block_writes is set, like a full socket does. */
static int t2643_bio_create(BIO *bio)
{
  BIO_set_init(bio, 1);
  return 1;
}

static int t2643_bio_write(BIO *bio, const char *buf, int len)
{
  int rc;
  BIO_clear_retry_flags(bio);
  if(t2643_block_writes) {
    BIO_set_retry_write(bio);
    return -1;
  }
  rc = BIO_write(BIO_next(bio), buf, len);
  BIO_copy_next_retry(bio);
  return rc;
}

static int t2643_bio_read(BIO *bio, char *buf, int len)
{
  int rc;
  BIO_clear_retry_flags(bio);
  rc = BIO_read(BIO_next(bio), buf, len);
  BIO_copy_next_retry(bio);
  return rc;
}

static long t2643_bio_ctrl(BIO *bio, int cmd, long num, void *ptr)
{
  return BIO_ctrl(BIO_next(bio), cmd, num, ptr);
}

/* Advance one peer of the in-memory handshake, accepting blocked I/O. */
static bool t2643_handshake_step(SSL *ssl)
{
  int rc, error;
  if(SSL_is_init_finished(ssl))
    return TRUE;
  rc = SSL_do_handshake(ssl);
  if(rc == 1)
    return TRUE;
  error = SSL_get_error(ssl, rc);
  return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

/* Shut down a client connection of the given TLS version while its
 * close_notify cannot be written at first. */
static void t2643_blocked_shutdown(CURL *easy, const char *cert,
                                   uint16_t version)
{
  SSL_CTX *client_ctx = NULL, *server_ctx = NULL;
  SSL *client = NULL, *server = NULL;
  BIO *client_bio = NULL, *server_bio = NULL, *filter = NULL;
  BIO_METHOD *method = NULL;
  struct ossl_ctx backend;
  struct ssl_connect_data connssl;
  struct connectdata connection;
  struct Curl_cfilter cf;
  struct Curl_cftype cft;
  CURLcode result;
  bool done;
  char buf[16];
  int i, rc;

  t2643_block_writes = FALSE;

  /* Connect real client and server SSL objects over an in-memory BIO pair.
   * The test harness supplies the server certificate and key. */
  client_ctx = SSL_CTX_new(TLS_client_method());
  server_ctx = SSL_CTX_new(TLS_server_method());
  abort_unless(client_ctx && server_ctx, "SSL contexts");
  abort_unless(SSL_CTX_set_min_proto_version(client_ctx, version) == 1 &&
               SSL_CTX_set_max_proto_version(client_ctx, version) == 1,
               "client TLS version");
  abort_unless(SSL_CTX_set_min_proto_version(server_ctx, version) == 1 &&
               SSL_CTX_set_max_proto_version(server_ctx, version) == 1,
               "server TLS version");
  abort_unless(cert && SSL_CTX_use_certificate_file(server_ctx, cert,
                                                    SSL_FILETYPE_PEM) == 1,
               "server certificate");
  abort_unless(SSL_CTX_use_PrivateKey_file(server_ctx, cert,
                                           SSL_FILETYPE_PEM) == 1,
               "server private key");
  client = SSL_new(client_ctx);
  server = SSL_new(server_ctx);
  abort_unless(client && server, "SSL connections");
  abort_unless(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1,
               "BIO pair");
  /* Place the write-blocking filter on the client side. */
  method = BIO_meth_new(BIO_TYPE_FILTER, "unit2643 blocking write");
  abort_unless(method, "BIO method");
  abort_unless(BIO_meth_set_write(method, t2643_bio_write) &&
               BIO_meth_set_read(method, t2643_bio_read) &&
               BIO_meth_set_create(method, t2643_bio_create) &&
               BIO_meth_set_ctrl(method, t2643_bio_ctrl), "BIO callbacks");
  filter = BIO_new(method);
  abort_unless(filter, "filter BIO");
  BIO_push(filter, client_bio);
  client_bio = NULL;
  SSL_set_bio(client, filter, filter);
  filter = NULL;
  SSL_set_bio(server, server_bio, server_bio);
  server_bio = NULL;
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  for(i = 0; i < 100 &&
      (!SSL_is_init_finished(client) || !SSL_is_init_finished(server)); i++)
    abort_unless(t2643_handshake_step(client) && t2643_handshake_step(server),
                 "TLS handshake step");
  abort_unless(SSL_is_init_finished(client) && SSL_is_init_finished(server),
               "TLS handshake complete");
  abort_unless(SSL_version(client) == version, "negotiated TLS version");

  /* Give the backend shutdown entry point a minimal filter context with the
   * established client SSL object. */
  memset(&backend, 0, sizeof(backend));
  memset(&connssl, 0, sizeof(connssl));
  memset(&connection, 0, sizeof(connection));
  memset(&cf, 0, sizeof(cf));
  cft = Curl_cft_ssl;
  backend.ssl = client;
  connssl.backend = &backend;
  connssl.ssl_impl = &Curl_ssl_openssl;
  cf.cft = &cft;
  cf.ctx = &connssl;
  Curl_cfchain_init(&connection.chain, &connection, TRUE);
  Curl_cfchain_add(&connection.chain, &cf);

  /* The close_notify cannot be written. */
  t2643_block_writes = TRUE;
  done = TRUE;
  result = Curl_ssl_openssl.shut_down(&cf, easy, TRUE, &done);
  fail_unless(result == CURLE_OK, "1st shutdown, blocked");
  fail_unless(!done, "1st shutdown, blocked, is not done");
  fail_unless(connssl.io_need == CURL_SSL_IO_NEED_SEND,
              "1st shutdown, blocked, needs send");

  /* It still cannot. Waiting for the peer now would be wrong, as the peer
   * has not been told about the shutdown. */
  done = TRUE;
  result = Curl_ssl_openssl.shut_down(&cf, easy, TRUE, &done);
  fail_unless(result == CURLE_OK, "2nd shutdown, blocked");
  fail_unless(!done, "2nd shutdown, blocked, is not done");
  fail_unless(connssl.io_need == CURL_SSL_IO_NEED_SEND,
              "2nd shutdown, blocked, needs send");
  ERR_clear_error();
  rc = SSL_read(server, buf, (int)sizeof(buf));
  fail_unless(SSL_get_error(server, rc) == SSL_ERROR_WANT_READ,
              "server has not received close_notify");

  /* Once writable, it goes out and only the one from the peer is missing. */
  t2643_block_writes = FALSE;
  done = TRUE;
  result = Curl_ssl_openssl.shut_down(&cf, easy, TRUE, &done);
  fail_unless(result == CURLE_OK, "3rd shutdown, writable");
  fail_unless(!backend.shutdown_pending,
              "3rd shutdown, writable, is not pending");
  fail_unless(!done, "3rd shutdown, writable, is not done");
  fail_unless(connssl.io_need == CURL_SSL_IO_NEED_RECV,
              "3rd shutdown, writable, needs recv");
  ERR_clear_error();
  rc = SSL_read(server, buf, (int)sizeof(buf));
  fail_unless(SSL_get_error(server, rc) == SSL_ERROR_ZERO_RETURN,
              "server received close_notify");

  /* The close_notify from the peer completes the shutdown. */
  ERR_clear_error();
  rc = SSL_shutdown(server);
  fail_unless(rc >= 0, "server sent close_notify");
  done = FALSE;
  result = Curl_ssl_openssl.shut_down(&cf, easy, TRUE, &done);
  fail_unless(result == CURLE_OK, "4th shutdown, peer closed");
  fail_unless(done, "4th shutdown, peer closed, is done");

unit_test_abort:
  BIO_free_all(filter);
  BIO_free(client_bio);
  BIO_free(server_bio);
  SSL_free(client);
  SSL_free(server);
  BIO_meth_free(method);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static CURLcode t2643_setup(CURL **easy)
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

static void t2643_stop(CURL *easy)
{
  curl_easy_cleanup(easy);
  curl_global_cleanup();
}

static CURLcode test_unit2643(const char *arg)
{
  CURL *easy;

  UNITTEST_BEGIN(t2643_setup(&easy))

#ifndef OPENSSL_NO_TLS1_2
  curl_mfprintf(stderr, "blocked close_notify with TLS 1.2\n");
  t2643_blocked_shutdown(easy, arg, TLS1_2_VERSION);
#endif
#if defined(TLS1_3_VERSION) && !defined(OPENSSL_NO_TLS1_3)
  curl_mfprintf(stderr, "blocked close_notify with TLS 1.3\n");
  t2643_blocked_shutdown(easy, arg, TLS1_3_VERSION);
#endif

  UNITTEST_END(t2643_stop(easy))
}

#else

static CURLcode test_unit2643(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE
  UNITTEST_END_SIMPLE
}

#endif
