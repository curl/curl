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
 * Verify that libcurl does not resume a cached OpenSSL TLS session after a
 * certificate in its validated chain expires.
 *
 * The test generates an in-memory CA and short-lived certificate chain and
 * runs a single-threaded non-blocking OpenSSL HTTPS server on loopback:
 *   - "leaf" mode (test 3443): the server leaf certificate expires shortly.
 *   - "inter" mode (test 3444): the intermediate CA expires shortly while
 *     the server leaf certificate remains valid.
 *
 * It performs three transfers against this server:
 *   1. A full handshake while the chain is valid, caching the TLS session.
 *   2. A fresh connection while still valid, asserting the cached session is
 *      actually offered and resumed.
 *   3. A fresh connection after the short-lived certificate expires,
 *      asserting the cached session is not resumed and verification fails
 *      with CURLE_PEER_FAILED_VERIFICATION.
 */

#ifdef USE_OPENSSL

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#define T3443_SHORT_TTL 4

static EVP_PKEY *t3443_gen_key(void)
{
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
  if(!pctx)
    return NULL;
  if(EVP_PKEY_keygen_init(pctx) <= 0 ||
     EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0 ||
     EVP_PKEY_keygen(pctx, &pkey) <= 0) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }
  EVP_PKEY_CTX_free(pctx);
  return pkey;
}

static int t3443_add_ext(X509 *cert, X509 *issuer, int nid, const char *val)
{
  X509V3_CTX ctx;
  X509_EXTENSION *ex;
  int ok;

  X509V3_set_ctx_nodb(&ctx);
  X509V3_set_ctx(&ctx, issuer, cert, NULL, NULL, 0);
  ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, val);
  if(!ex)
    return 0;
  ok = X509_add_ext(cert, ex, -1);
  X509_EXTENSION_free(ex);
  return ok;
}

static X509 *t3443_make_cert(EVP_PKEY *key, X509 *issuer, EVP_PKEY *sign_key,
                             long serial, const char *cn,
                             time_t not_before, time_t not_after, bool is_ca)
{
  X509 *x = X509_new();
  X509_NAME *name;

  if(!x)
    return NULL;

  if(!X509_set_version(x, 2) ||
     !ASN1_INTEGER_set(X509_get_serialNumber(x), serial) ||
     !ASN1_TIME_set(X509_getm_notBefore(x), not_before) ||
     !ASN1_TIME_set(X509_getm_notAfter(x), not_after) ||
     !X509_set_pubkey(x, key))
    goto fail;

  name = X509_get_subject_name(x);
  if(!name ||
     !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                 (const unsigned char *)cn, -1, -1, 0) ||
     !X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : name))
    goto fail;

  if(is_ca) {
    if(!t3443_add_ext(x, issuer ? issuer : x, NID_basic_constraints,
                      "critical,CA:TRUE") ||
       !t3443_add_ext(x, issuer ? issuer : x, NID_key_usage,
                      "critical,keyCertSign,cRLSign") ||
       !t3443_add_ext(x, issuer ? issuer : x, NID_subject_key_identifier,
                      "hash"))
      goto fail;
    if(issuer &&
       !t3443_add_ext(x, issuer, NID_authority_key_identifier, "keyid"))
      goto fail;
  }
  else {
    if(!t3443_add_ext(x, issuer, NID_basic_constraints, "critical,CA:FALSE") ||
       !t3443_add_ext(x, issuer, NID_key_usage, "critical,digitalSignature") ||
       !t3443_add_ext(x, issuer, NID_ext_key_usage, "serverAuth") ||
       !t3443_add_ext(x, issuer, NID_subject_alt_name, "DNS:localhost") ||
       !t3443_add_ext(x, issuer, NID_subject_key_identifier, "hash") ||
       !t3443_add_ext(x, issuer, NID_authority_key_identifier, "keyid"))
      goto fail;
  }

  if(!X509_sign(x, sign_key, EVP_sha256()))
    goto fail;

  return x;

fail:
  X509_free(x);
  return NULL;
}

static curl_socket_t t3443_listen(unsigned short *portp)
{
  curl_socket_t lsock = CURL_SOCKET(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in sa;
  curl_socklen_t salen = sizeof(sa);
  int one = 1;

  if(lsock == CURL_SOCKET_BAD)
    return CURL_SOCKET_BAD;

  (void)setsockopt(lsock, SOL_SOCKET, SO_REUSEADDR,
                   (const char *)&one, sizeof(one));

  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa.sin_port = 0;

  if(bind(lsock, (struct sockaddr *)&sa, sizeof(sa)) ||
     listen(lsock, 4) ||
     getsockname(lsock, (struct sockaddr *)&sa, &salen) ||
     !BIO_socket_nbio((int)lsock, 1)) {
    sclose(lsock);
    return CURL_SOCKET_BAD;
  }

  *portp = ntohs(sa.sin_port);
  return lsock;
}

static CURLcode t3443_run_transfer(CURLM *multi, CURL *easy,
                                   SSL_CTX *srv_ctx, curl_socket_t lsock,
                                   int *reusedp)
{
  static const char resp[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Length: 2\r\n"
    "Connection: close\r\n"
    "\r\n"
    "OK";
  curl_socket_t csock = CURL_SOCKET_BAD;
  SSL *srv_ssl = NULL;
  char reqbuf[512];
  size_t reqlen = 0;
  size_t sent = 0;
  /* 0=accept, 1=handshake, 2=read, 3=write, 4=shutdown, 5=done */
  int state = 0;
  int running = 1;
  CURLcode xfer_result = TEST_ERR_FAILURE;
  CURLMcode mres;

  *reusedp = 0;
  mres = curl_multi_add_handle(multi, easy);
  if(mres)
    return TEST_ERR_MAJOR_BAD;

  while(running) {
    struct curl_waitfd extra[1];
    unsigned int nextra = 0;
    CURLMsg *msg;
    int msgs_left;

    mres = curl_multi_perform(multi, &running);
    if(mres) {
      xfer_result = TEST_ERR_MAJOR_BAD;
      break;
    }

    if(state == 0) {
      csock = CURL_ACCEPT(lsock, NULL, NULL);
      if(csock != CURL_SOCKET_BAD) {
        if(!BIO_socket_nbio((int)csock, 1)) {
          state = 5;
        }
        else {
          srv_ssl = SSL_new(srv_ctx);
          if(!srv_ssl || !SSL_set_fd(srv_ssl, (int)csock))
            state = 5;
          else
            state = 1;
        }
      }
    }

    if(state == 1) {
      int rc = SSL_accept(srv_ssl);
      if(rc == 1) {
        *reusedp = (int)SSL_session_reused(srv_ssl);
        state = 2;
      }
      else {
        int err = SSL_get_error(srv_ssl, rc);
        if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
          state = 5;
      }
    }

    if(state == 2) {
      int rc = SSL_read(srv_ssl, reqbuf + reqlen,
                        (int)(sizeof(reqbuf) - 1 - reqlen));
      if(rc > 0) {
        reqlen += (size_t)rc;
        reqbuf[reqlen] = '\0';
        if(strstr(reqbuf, "\r\n\r\n"))
          state = 3;
      }
      else {
        int err = SSL_get_error(srv_ssl, rc);
        if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
          state = 5;
      }
    }

    if(state == 3) {
      int rc = SSL_write(srv_ssl, resp + sent,
                         (int)(sizeof(resp) - 1 - sent));
      if(rc > 0) {
        sent += (size_t)rc;
        if(sent == sizeof(resp) - 1)
          state = 4;
      }
      else {
        int err = SSL_get_error(srv_ssl, rc);
        if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
          state = 5;
      }
    }

    if(state == 4) {
      int rc = SSL_shutdown(srv_ssl);
      if(rc >= 0)
        state = 5;
      else {
        int err = SSL_get_error(srv_ssl, rc);
        if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
          state = 5;
      }
    }

    msg = curl_multi_info_read(multi, &msgs_left);
    while(msg) {
      if(msg->msg == CURLMSG_DONE)
        xfer_result = msg->data.result;
      msg = curl_multi_info_read(multi, &msgs_left);
    }

    if(!running)
      break;

    if(state == 0) {
      extra[0].fd = lsock;
      extra[0].events = CURL_WAIT_POLLIN;
      extra[0].revents = 0;
      nextra = 1;
    }
    else if(state < 5 && csock != CURL_SOCKET_BAD) {
      extra[0].fd = csock;
      extra[0].events = CURL_WAIT_POLLIN | CURL_WAIT_POLLOUT;
      extra[0].revents = 0;
      nextra = 1;
    }

    mres = curl_multi_poll(multi, nextra ? extra : NULL, nextra, 20, NULL);
    if(mres) {
      xfer_result = TEST_ERR_MAJOR_BAD;
      break;
    }
  }

  curl_multi_remove_handle(multi, easy);
  SSL_free(srv_ssl);
  if(csock != CURL_SOCKET_BAD)
    sclose(csock);
  return xfer_result;
}

static CURLcode test_lib3443(const char *URL)
{
  bool expire_inter = !strcmp(URL, "inter");
  EVP_PKEY *ca_key = NULL;
  EVP_PKEY *inter_key = NULL;
  EVP_PKEY *leaf_key = NULL;
  X509 *ca_cert = NULL;
  X509 *inter_cert = NULL;
  X509 *leaf_cert = NULL;
  BIO *ca_bio = NULL;
  SSL_CTX *srv_ctx = NULL;
  curl_socket_t lsock = CURL_SOCKET_BAD;
  CURLM *multi = NULL;
  CURL *curl = NULL;
  struct curl_slist *resolve_list = NULL;
  struct curl_blob ca_blob;
  char url[128];
  char resolve_entry[128];
  unsigned short port = 0;
  time_t now;
  time_t expiry;
  int reused = 0;
  CURLcode result = TEST_ERR_MAJOR_BAD;
  static const unsigned char sid_ctx[] = "lib3443";

  global_init(CURL_GLOBAL_ALL);

  now = time(NULL);
  expiry = now + T3443_SHORT_TTL;

  ca_key = t3443_gen_key();
  leaf_key = t3443_gen_key();
  if(!ca_key || !leaf_key)
    goto test_cleanup;

  ca_cert = t3443_make_cert(ca_key, NULL, ca_key, 1, "Test Root CA",
                            now - 60, now + 3600, TRUE);
  if(!ca_cert)
    goto test_cleanup;

  if(expire_inter) {
    inter_key = t3443_gen_key();
    if(!inter_key)
      goto test_cleanup;
    inter_cert = t3443_make_cert(inter_key, ca_cert, ca_key, 2,
                                 "Test Intermediate CA",
                                 now - 60, expiry, TRUE);
    if(!inter_cert)
      goto test_cleanup;
    leaf_cert = t3443_make_cert(leaf_key, inter_cert, inter_key, 3,
                                "localhost", now - 60, now + 3600, FALSE);
  }
  else {
    leaf_cert = t3443_make_cert(leaf_key, ca_cert, ca_key, 2,
                                "localhost", now - 60, expiry, FALSE);
  }
  if(!leaf_cert)
    goto test_cleanup;

  ca_bio = BIO_new(BIO_s_mem());
  if(!ca_bio || !PEM_write_bio_X509(ca_bio, ca_cert))
    goto test_cleanup;
  {
    char *pem = NULL;
    long pemlen = BIO_get_mem_data(ca_bio, &pem);
    if(!pem || pemlen <= 0)
      goto test_cleanup;
    ca_blob.data = pem;
    ca_blob.len = (size_t)pemlen;
    ca_blob.flags = CURL_BLOB_COPY;
  }

  srv_ctx = SSL_CTX_new(TLS_server_method());
  if(!srv_ctx)
    goto test_cleanup;
  SSL_CTX_set_session_cache_mode(srv_ctx, SSL_SESS_CACHE_SERVER);
  SSL_CTX_set_timeout(srv_ctx, 300);
  if(!SSL_CTX_set_session_id_context(srv_ctx, sid_ctx,
                                     (unsigned int)sizeof(sid_ctx)) ||
     !SSL_CTX_use_certificate(srv_ctx, leaf_cert) ||
     !SSL_CTX_use_PrivateKey(srv_ctx, leaf_key))
    goto test_cleanup;
  if(inter_cert) {
    if(!SSL_CTX_add_extra_chain_cert(srv_ctx, inter_cert))
      goto test_cleanup;
    inter_cert = NULL; /* owned by srv_ctx now */
  }

  lsock = t3443_listen(&port);
  if(lsock == CURL_SOCKET_BAD)
    goto test_cleanup;

  curl_msnprintf(url, sizeof(url), "https://localhost:%u/",
                 (unsigned int)port);
  curl_msnprintf(resolve_entry, sizeof(resolve_entry),
                 "localhost:%u:127.0.0.1", (unsigned int)port);
  resolve_list = curl_slist_append(NULL, resolve_entry);
  if(!resolve_list)
    goto test_cleanup;

  multi_init(multi);
  easy_init(curl);
  easy_setopt(curl, CURLOPT_URL, url);
  easy_setopt(curl, CURLOPT_RESOLVE, resolve_list);
  easy_setopt(curl, CURLOPT_CAINFO_BLOB, &ca_blob);
  easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
  easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
  easy_setopt(curl, CURLOPT_WRITEFUNCTION, tutil_throwaway_cb);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  /* 1. Full handshake while the certificate chain is genuinely valid.
     This verifies the peer and caches the TLS session. */
  result = t3443_run_transfer(multi, curl, srv_ctx, lsock, &reused);
  if(result || reused) {
    curl_mfprintf(stderr,
                  "first transfer: result=%d reused=%d (expected 0, 0)\n",
                  (int)result, reused);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  /* 2. Fresh connection while still valid: assert the cached session is
     actually offered and resumed. */
  easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
  result = t3443_run_transfer(multi, curl, srv_ctx, lsock, &reused);
  if(result || !reused) {
    curl_mfprintf(stderr,
                  "second transfer: result=%d reused=%d (expected 0, 1)\n",
                  (int)result, reused);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  /* 3. Wait until the short-lived certificate has expired. */
  while(time(NULL) <= expiry)
    curlx_wait_ms(100);

  /* 4. Fresh connection after expiry: the cached session must not be resumed,
     forcing a full handshake that fails certificate verification. */
  result = t3443_run_transfer(multi, curl, srv_ctx, lsock, &reused);
  if(result == CURLE_PEER_FAILED_VERIFICATION && !reused)
    result = CURLE_OK;
  else {
    curl_mfprintf(stderr,
                  "third transfer: result=%d reused=%d (expected %d, 0)\n",
                  (int)result, reused, (int)CURLE_PEER_FAILED_VERIFICATION);
    result = TEST_ERR_FAILURE;
  }

test_cleanup:
  curl_easy_cleanup(curl);
  curl_multi_cleanup(multi);
  curl_slist_free_all(resolve_list);
  if(lsock != CURL_SOCKET_BAD)
    sclose(lsock);
  SSL_CTX_free(srv_ctx);
  BIO_free(ca_bio);
  X509_free(leaf_cert);
  X509_free(inter_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(leaf_key);
  EVP_PKEY_free(inter_key);
  EVP_PKEY_free(ca_key);
  curl_global_cleanup();

  return result;
}

#else /* !USE_OPENSSL */
static CURLcode test_lib3443(const char *URL)
{
  (void)URL;
  return CURLE_OK;
}
#endif
