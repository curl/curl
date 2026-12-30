/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | | |_) | |
 *                            | (__| |_| |  _ <| |___
 *                             \___|\___/|_| \_\_____|
 *
 * Copyright (C) David Bures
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

#ifdef USE_SCHANNEL
#include "urldata.h"
#include "cfilters.h"
#include "curl_sspi.h"
#include "curl_trc.h"
#include "multihandle.h"
#include "vtls/schannel.h"
#include "vtls/schannel_int.h"
#include "vtls/vtls_int.h"

/* The network takes two bytes, then it blocks once. A record looks like
   "<data>", a reply to handshake message "?" is "!" and close_notify "." */
static struct {
  char sent[64];
  size_t nsent;
  size_t room;
  unsigned int blocks;
  unsigned int records;
  const char *incoming;
  bool stuck;
  bool need_more;
} t2646;

static SECURITY_STATUS SEC_ENTRY t2646_encrypt(PCtxtHandle context,
                                               unsigned long qop,
                                               PSecBufferDesc message,
                                               unsigned long seqno)
{
  (void)context;
  (void)qop;
  (void)seqno;
  t2646.records++;
  *(char *)message->pBuffers[0].pvBuffer = '<';
  *(char *)message->pBuffers[2].pvBuffer = '>';
  return SEC_E_OK;
}

static SECURITY_STATUS SEC_ENTRY t2646_decrypt(PCtxtHandle context,
                                               PSecBufferDesc message,
                                               unsigned long seqno,
                                               unsigned long *qop)
{
  (void)context;
  (void)seqno;
  (void)qop;
  message->pBuffers[3].BufferType = SECBUFFER_EXTRA;
  message->pBuffers[3].cbBuffer = message->pBuffers[0].cbBuffer;
  return SEC_I_RENEGOTIATE;
}

static SECURITY_STATUS SEC_ENTRY t2646_token(
  PCredHandle credential, PCtxtHandle context, TCHAR *target,
  unsigned long flags, unsigned long reserved, unsigned long representation,
  PSecBufferDesc input_desc, unsigned long reserved2, PCtxtHandle new_context,
  PSecBufferDesc output_desc, unsigned long *attributes, PTimeStamp expiry)
{
  static char reply[] = "!";
  static char close_notify[] = ".";
  (void)credential;
  (void)context;
  (void)target;
  (void)reserved;
  (void)representation;
  (void)reserved2;
  (void)new_context;
  (void)expiry;
  *attributes = flags;
  if(input_desc && t2646.need_more) {
    t2646.need_more = FALSE;
    return SEC_I_CONTINUE_NEEDED;
  }
  output_desc->pBuffers[0].BufferType = SECBUFFER_TOKEN;
  output_desc->pBuffers[0].pvBuffer = input_desc ? reply : close_notify;
  output_desc->pBuffers[0].cbBuffer = 1;
  return SEC_E_OK;
}

static SECURITY_STATUS SEC_ENTRY t2646_control(PCtxtHandle context,
                                               PSecBufferDesc input_desc)
{
  (void)context;
  (void)input_desc;
  return SEC_E_OK;
}

static SECURITY_STATUS SEC_ENTRY t2646_query(PCtxtHandle context,
                                             unsigned long attribute,
                                             void *buffer)
{
  static const SecPkgContext_StreamSizes sizes = { 1, 1, 16, 0, 0 };
  (void)context;
  fail_unless(attribute == SECPKG_ATTR_STREAM_SIZES, "unexpected query");
  memcpy(buffer, &sizes, sizeof(sizes));
  return SEC_E_OK;
}

static SECURITY_STATUS SEC_ENTRY t2646_free(void *buffer)
{
  (void)buffer;
  return SEC_E_OK;
}

static CURLcode t2646_send(struct Curl_cfilter *cf, struct Curl_easy *data,
                           const uint8_t *buf, size_t len, bool eos,
                           size_t *pnwritten)
{
  (void)cf;
  (void)data;
  (void)eos;
  *pnwritten = 0;
  if(!t2646.room) {
    if(++t2646.blocks > 100)
      return CURLE_SEND_ERROR;
    if(t2646.stuck)
      return CURLE_OK;
    t2646.room = 2;
    return CURLE_AGAIN;
  }
  len = CURLMIN(len, t2646.room);
  memcpy(t2646.sent + t2646.nsent, buf, len);
  t2646.nsent += len;
  t2646.room -= len;
  *pnwritten = len;
  return CURLE_OK;
}

static CURLcode t2646_recv(struct Curl_cfilter *cf, struct Curl_easy *data,
                           char *buf, size_t len, size_t *pnread)
{
  (void)cf;
  (void)data;
  (void)len;
  *pnread = 0;
  if(!t2646.incoming)
    return CURLE_AGAIN;
  *pnread = strlen(t2646.incoming);
  memcpy(buf, t2646.incoming, *pnread);
  t2646.incoming = NULL;
  return CURLE_OK;
}

static const struct Curl_cftype t2646_cft = {
  "TEST",
  CF_TYPE_IP_CONNECT,
  CURL_LOG_LVL_NONE,
  NULL,
  Curl_cf_def_connect,
  Curl_cf_def_shutdown,
  Curl_cf_def_adjust_pollset,
  Curl_cf_def_data_pending,
  t2646_send,
  t2646_recv,
  Curl_cf_def_cntrl,
  Curl_cf_def_conn_is_alive,
  Curl_cf_def_conn_keep_alive,
  Curl_cf_def_query,
};

static int t2646_abort(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                       curl_off_t ultotal, curl_off_t ulnow)
{
  (void)clientp;
  (void)dltotal;
  (void)dlnow;
  (void)ultotal;
  (void)ulnow;
  return 1;
}

static void t2646_run(struct Curl_easy *data, curl_socket_t sock, bool cancel)
{
  static char hostname[] = "example.invalid";
  static struct schannel_ssl_backend_data backend;
  static struct Curl_schannel_cred cred;
  static struct Curl_schannel_ctxt ctxt;
  static struct ssl_connect_data connssl;
  static struct connectdata conn;
  static struct Curl_peer origin;
  static struct Curl_cfilter cf;
  static struct Curl_cfilter lower;
  const struct Curl_ssl *ssl = &Curl_ssl_schannel;
  CURLcode result;
  size_t n;
  char buf[8];
  bool done = FALSE;
  int i;

  memset(&t2646, 0, sizeof(t2646));
  memset(&backend, 0, sizeof(backend));
  memset(&connssl, 0, sizeof(connssl));
  memset(&conn, 0, sizeof(conn));
  memset(&cf, 0, sizeof(cf));
  backend.cred = &cred;
  backend.ctxt = &ctxt;
  t2646_query(NULL, SECPKG_ATTR_STREAM_SIZES, &backend.stream_sizes);
  Curl_bufq_init2(&backend.decdata, 64, 1, BUFQ_OPT_SOFT_LIMIT);
  origin.hostname = hostname;
  connssl.backend = &backend;
  connssl.peer.origin = &origin;
  connssl.state = ssl_connection_complete;
  connssl.connecting_state = ssl_connect_done;
  Curl_cfchain_init(&conn.chain, &conn, TRUE);
  Curl_cfchain_add(&conn.chain, &cf);
  conn.chain.sock = sock;
  cf.cft = &Curl_cft_ssl;
  cf.ctx = &connssl;
  cf.connected = TRUE;
  cf.next = &lower;
  lower.cft = &t2646_cft;
  data->mstate = MSTATE_PERFORMING;

  if(cancel) {
    /* Start renegotiating on recv, then resume on send. */
    t2646.need_more = TRUE;
    t2646.incoming = "?";
    result = ssl->recv_plain(&cf, data, buf, sizeof(buf), &n);
    fail_unless(result == CURLE_AGAIN && !n, "waiting for handshake data");

    /* Abort while the handshake reply is blocked. */
    curl_easy_setopt(data, CURLOPT_XFERINFOFUNCTION, t2646_abort);
    curl_easy_setopt(data, CURLOPT_NOPROGRESS, 0L);
    t2646.incoming = "?";
    result = ssl->send_plain(&cf, data, "abc", 3, &n);
    fail_unless(result == CURLE_ABORTED_BY_CALLBACK && !n, "aborted");
    fail_unless(conn.bits.close, "connection must not be reused");
    result = ssl->recv_plain(&cf, data, buf, sizeof(buf), &n);
    fail_unless(result == CURLE_ABORTED_BY_CALLBACK && !n, "recv after abort");
    result = ssl->send_plain(&cf, data, "abc", 3, &n);
    fail_unless(result == CURLE_SEND_ERROR && !n, "send after abort");
    fail_unless(!t2646.nsent, "send did not flush the handshake reply");
    result = ssl->shut_down(&cf, data, TRUE, &done);
    fail_unless(!result && done && !t2646.nsent, "shutdown sent nothing");
    goto out;
  }

  /* a retry may come from another buffer and with more data */
  result = ssl->send_plain(&cf, data, "abc", 3, &n);
  fail_unless(result == CURLE_AGAIN && !n, "blocked send");
  for(i = 0; result == CURLE_AGAIN && i < 10; i++)
    result = ssl->send_plain(&cf, data, "abcdef", 6, &n);
  fail_unless(!result && n == 3, "the retry sends the first record only");
  fail_unless(t2646.records == 1, "it is not encrypted again");

  /* a handshake message has to wait for the record in front of it */
  t2646.room = 2;
  result = ssl->send_plain(&cf, data, "def", 3, &n);
  fail_unless(result == CURLE_AGAIN && !n, "blocked again");
  fail_unless(!strcmp(t2646.sent, "<abc><d"), "partial record");
  t2646.incoming = "?";
  result = ssl->recv_plain(&cf, data, buf, sizeof(buf), &n);
  fail_unless(result == CURLE_AGAIN && !n, "no data received");
  result = ssl->send_plain(&cf, data, "def", 3, &n);
  fail_unless(!result && n == 3, "the record was sent meanwhile");
  fail_unless(!conn.bits.close, "a blocked send allows reuse");

  /* success without progress must not be tried forever */
  t2646.room = 0;
  t2646.blocks = 0;
  t2646.stuck = TRUE;
  result = ssl->send_plain(&cf, data, "ghi", 3, &n);
  fail_unless(result == CURLE_AGAIN && !n, "no progress is like blocked");
  fail_unless(t2646.blocks == 1, "only tried once");
  t2646.stuck = FALSE;

  /* close_notify has to wait for that record as well */
  backend.recv_connection_closed = TRUE;
  for(i = 0; !done && i < 10; i++) {
    result = ssl->shut_down(&cf, data, TRUE, &done);
    fail_unless(!result, "shutdown");
  }
  fail_unless(done, "shutdown is done");
  curl_mfprintf(stderr, "sent: %s\n", t2646.sent);
  fail_unless(!strcmp(t2646.sent, "<abc><def>!<ghi>."), "wrong order");

out:
  backend.cred = NULL;
  backend.ctxt = NULL;
  ssl->close(&cf, data);
  data->mstate = MSTATE_INIT;
}

static void t2646_stop(CURL *easy, curl_socket_t sock)
{
  if(sock != CURL_SOCKET_BAD)
    sclose(sock);
  curl_easy_cleanup(easy);
  curl_global_cleanup();
}

static CURLcode t2646_setup(CURL **easy, curl_socket_t *sock)
{
  CURLcode result = CURLE_OK;
  global_init(CURL_GLOBAL_ALL);
  *easy = curl_easy_init();
  *sock = CURL_SOCKET(AF_INET, SOCK_DGRAM, 0);
  if(!*easy || (*sock == CURL_SOCKET_BAD)) {
    t2646_stop(*easy, *sock);
    result = CURLE_FAILED_INIT;
  }
  return result;
}
#endif

static CURLcode test_unit2646(const char *arg)
{
#ifdef USE_SCHANNEL
  CURL *easy = NULL;
  curl_socket_t sock = CURL_SOCKET_BAD;
  PSecurityFunctionTable original;
  SecurityFunctionTable functions;
  UNITTEST_BEGIN(t2646_setup(&easy, &sock))

  original = Curl_pSecFn;
  functions = *original;
  functions.EncryptMessage = t2646_encrypt;
  functions.DecryptMessage = t2646_decrypt;
  functions.InitializeSecurityContext = t2646_token;
  functions.ApplyControlToken = t2646_control;
  functions.QueryContextAttributes = t2646_query;
  functions.FreeContextBuffer = t2646_free;
  Curl_pSecFn = &functions;
  t2646_run(easy, sock, FALSE);
  t2646_run(easy, sock, TRUE);
  Curl_pSecFn = original;

  UNITTEST_END(t2646_stop(easy, sock))
#else
  (void)arg;
  return CURLE_OK;
#endif
}
