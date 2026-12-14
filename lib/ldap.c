/***************************************************************************
 *                      _   _ ____  _
 *  Project         ___| | | |  _ \| |
 *                 / __| | | | |_) | |
 *                | (__| |_| |  _ <| |___
 *                 \___|\___/|_| \_\_____|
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
#include "curl_setup.h"
#include "urldata.h"
#include "curl_ldap.h"

#if !defined(CURL_DISABLE_LDAP) && !defined(USE_OPENLDAP)

#if defined(CURL_HAVE_DIAG) && defined(__APPLE__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif

/*
 * Notice that USE_OPENLDAP is only a source code selection switch. When
 * libcurl is built with USE_OPENLDAP defined the libcurl source code that
 * gets compiled is the code from openldap.c, otherwise the code that gets
 * compiled is the code from ldap.c.
 *
 * When USE_OPENLDAP is defined a recent version of the OpenLDAP library
 * might be required for compilation and runtime. In order to use ancient
 * OpenLDAP library versions, USE_OPENLDAP shall not be defined.
 */

#ifdef USE_WIN32_LDAP           /* Use Windows LDAP implementation. */
#  include <winldap.h>
/* Undefine indirect <wincrypt.h> symbols conflicting with AWS-LC/BoringSSL. */
#  undef X509_NAME
#  undef X509_EXTENSIONS
#  undef PKCS7_ISSUER_AND_SERIAL
#  undef PKCS7_SIGNER_INFO
#  undef OCSP_REQUEST
#  undef OCSP_RESPONSE
#  include <winber.h>
#else
#  define LDAP_DEPRECATED 1     /* Be sure ldap_init() is defined. */
#  ifdef HAVE_LBER_H
#    include <lber.h>
#  endif
#  include <ldap.h>
#  if defined(HAVE_LDAP_SSL) && defined(HAVE_LDAP_SSL_H)
#    include <ldap_ssl.h>
#  endif /* HAVE_LDAP_SSL && HAVE_LDAP_SSL_H */
#endif

#include "cfilters.h"
#include "sendf.h"
#include "curl_trc.h"
#include "escape.h"
#include "progress.h"
#include "transfer.h"
#include "curlx/strparse.h"
#include "bufref.h"
#include "curlx/multibyte.h"
#include "curlx/base64.h"
#include "connect.h"
#include "url.h"
#include "curl_sasl.h"
#include "strcase.h"

#ifdef USE_WIN32_LDAP
#define FREE_ON_WINLDAP(x) curlx_free(x)
#define curl_ldap_num_t    ULONG
#define ldap_timeval_t     struct l_timeval
#else
#define FREE_ON_WINLDAP(x) do {} while(0)
#define curl_ldap_num_t    int
#define ldap_timeval_t     struct timeval
#endif

#ifndef HAVE_LDAP_URL_PARSE

/* Use our own implementation. */

struct ldap_urldesc {
  char   *lud_host;
  int     lud_port;
#ifdef USE_WIN32_LDAP
  TCHAR  *lud_dn;
  TCHAR **lud_attrs;
#else
  char   *lud_dn;
  char  **lud_attrs;
#endif
  int     lud_scope;
#ifdef USE_WIN32_LDAP
  TCHAR  *lud_filter;
#else
  char   *lud_filter;
#endif
  char  **lud_exts;
  size_t  lud_attrs_dups; /* how many were dup'ed, this field is not in the
                             "real" struct so can only be used in code
                             without HAVE_LDAP_URL_PARSE defined */
};

#undef LDAPURLDesc
#define LDAPURLDesc struct ldap_urldesc

static curl_ldap_num_t ldap_url_parse_low(struct Curl_easy *data,
                                          const struct connectdata *conn,
                                          LDAPURLDesc **ludpp);
static void ldap_free_urldesc_low(LDAPURLDesc *ludp);

#undef ldap_free_urldesc
#define ldap_free_urldesc       ldap_free_urldesc_low

#endif /* !HAVE_LDAP_URL_PARSE */

#ifdef DEBUG_LDAP
#define LDAP_TRACE(x)                 \
  do {                                \
    ldap_trace_low("%u: ", __LINE__); \
    ldap_trace_low x;                 \
  } while(0)

static void ldap_trace_low(const char *fmt, ...) CURL_PRINTF(1, 2);
#else
#define LDAP_TRACE(x) Curl_nop_stmt
#endif

#if defined(USE_WIN32_LDAP) && defined(ldap_err2string)
/* Use ANSI error strings in Unicode builds */
#undef ldap_err2string
#define ldap_err2string ldap_err2stringA
#endif

#if defined(USE_WIN32_LDAP) && defined(_MSC_VER) && (_MSC_VER <= 1700)
/* Workaround for warning:
   'type cast' : conversion from 'int' to 'void *' of greater size */
#undef LDAP_OPT_ON
#undef LDAP_OPT_OFF
#define LDAP_OPT_ON   ((void *)(size_t)1)
#define LDAP_OPT_OFF  ((void *)(size_t)0)
#endif

#ifdef USE_WIN32_LDAP

#ifdef USE_WINDOWS_SSPI
static ULONG ldap_win_bind_auth(LDAP *server, const char *user,
                                const char *passwd, unsigned long authflags)
{
  ULONG method = 0;
  SEC_WINNT_AUTH_IDENTITY_EX cred;
  ULONG rc = LDAP_AUTH_METHOD_NOT_SUPPORTED;

  memset(&cred, 0, sizeof(cred));

#ifdef USE_SPNEGO
  if(authflags & CURLAUTH_NEGOTIATE) {
    method = LDAP_AUTH_NEGOTIATE;
  }
  else
#endif
#ifndef CURL_DISABLE_DIGEST_AUTH
  if(authflags & CURLAUTH_DIGEST) {
    method = LDAP_AUTH_DIGEST;
  }
  else
#endif
  {
    /* required anyway if one of upper preprocessor definitions enabled */
  }

  if(method && user && passwd) {
    CURLcode result = Curl_create_sspi_identity(user, passwd, &cred);
    if(!result) {
      rc = ldap_bind_s(server, NULL, (TCHAR *)&cred, method);
      Curl_sspi_free_identity(&cred);
    }
    else {
      rc = LDAP_NO_MEMORY;
    }
  }
  else {
    /* proceed with current user credentials */
    method = LDAP_AUTH_NEGOTIATE;
    rc = ldap_bind_s(server, NULL, NULL, method);
  }
  return rc;
}
#endif /* USE_WINDOWS_SSPI */

static ULONG ldap_win_bind(struct Curl_easy *data, LDAP *server,
                           const char *user, const char *passwd)
{
  ULONG rc = LDAP_INVALID_CREDENTIALS;

  PTCHAR inuser = NULL;
  PTCHAR inpass = NULL;

  if(user && passwd && (data->set.httpauth & CURLAUTH_BASIC)) {
    inuser = curlx_convert_UTF8_to_tchar(user);
    inpass = curlx_convert_UTF8_to_tchar(passwd);

    if(inuser && inpass)
      rc = ldap_simple_bind_s(server, inuser, inpass);
    else
      rc = LDAP_NO_MEMORY;

    curlx_free(inuser);
    curlx_free(inpass);
  }
#ifdef USE_WINDOWS_SSPI
  else {
    rc = ldap_win_bind_auth(server, user, passwd, data->set.httpauth);
  }
#endif

  return rc;
}
#endif /* USE_WIN32_LDAP */

/* RFC 2849: a string that is not a SAFE-STRING (leading ':' or '<', leading or
   trailing space, or any non-printable byte such as CR/LF) cannot go into LDIF
   as-is. DNs and values get base64-encoded instead; an attribute type has no
   base64 form in LDIF and is rejected by the caller. */
static bool ldap_str_needs_base64(const char *s, size_t len)
{
  size_t i;
  if(!len)
    return FALSE;
  if((s[0] == ':') || (s[0] == '<') || ISBLANK(s[0]) || ISBLANK(s[len - 1]))
    return TRUE;
  for(i = 0; i < len; i++)
    if(!ISPRINT(s[i]))
      return TRUE;
  return FALSE;
}

static bool ldap_value_needs_base64(const char *attr, size_t attr_len,
                                    const BerValue *val)
{
  if((attr_len > 7) && curl_strequal(";binary", attr + attr_len - 7))
    return TRUE;

  return ldap_str_needs_base64(val->bv_val, val->bv_len);
}

#ifdef USE_WIN32_LDAP
static BOOLEAN bypass_cert_verify(PLDAP Connection,
                                  PCCERT_CONTEXT *ppServerCert)
{
  (void)Connection;
  CertFreeCertificateContext(*ppServerCert);
  /* approve any certificate since the verification is set to bypass */
  return TRUE;
}
#endif

static CURLcode ldap_map_error(curl_ldap_num_t rc, CURLcode result)
{
  switch(rc) {
  case LDAP_NO_MEMORY:
    return CURLE_OUT_OF_MEMORY;
  case LDAP_INVALID_CREDENTIALS:
    return CURLE_LOGIN_DENIED;
  case LDAP_PROTOCOL_ERROR:
    return CURLE_UNSUPPORTED_PROTOCOL;
#if defined(LDAP_INSUFFICIENT_RIGHTS) || defined(USE_WIN32_LDAP)
  case LDAP_INSUFFICIENT_RIGHTS:
    return CURLE_REMOTE_ACCESS_DENIED;
#endif
#ifdef LDAP_INSUFFICIENT_ACCESS
  case LDAP_INSUFFICIENT_ACCESS:
    return CURLE_REMOTE_ACCESS_DENIED;
#endif
#if defined(LDAP_SERVER_DOWN) || defined(USE_WIN32_LDAP)
  case LDAP_SERVER_DOWN:
    return CURLE_RECV_ERROR;
#endif
#if defined(LDAP_TIMEOUT) || defined(USE_WIN32_LDAP)
  case LDAP_TIMEOUT:
    return CURLE_OPERATION_TIMEDOUT;
#endif
  default:
    break;
  }
  return result;
}

#if !defined(USE_WIN32_LDAP) && defined(LDAP_SASL_BIND_IN_PROGRESS)
#define CURL_META_LDAP_SASL "meta:proto:ldap:sasl"

struct ldap_sasl_ctx {
  LDAP *server;
  struct berval *servercred;
  int rc;
};

static void ldap_sasl_ctx_dtor(const void *key, size_t klen, void *entry)
{
  struct ldap_sasl_ctx *ctx = entry;
  (void)key;
  (void)klen;
  if(ctx->servercred)
    ber_bvfree(ctx->servercred);
  curlx_free(ctx);
}

static CURLcode ldap_sasl_parse_options(struct SASL *sasl, const char *ptr)
{
  CURLcode result = CURLE_OK;

  while(!result && ptr && *ptr) {
    const char *key = ptr;
    const char *value;

    while(*ptr && *ptr != '=')
      ptr++;

    value = ptr + 1;

    while(*ptr && *ptr != ';')
      ptr++;

    if(checkprefix("AUTH=", key))
      result = Curl_sasl_parse_url_auth_option(sasl, value, ptr - value);
    else
      result = CURLE_SETOPT_OPTION_SYNTAX;

    if(*ptr == ';')
      ptr++;
  }

  return result == CURLE_URL_MALFORMAT ? CURLE_SETOPT_OPTION_SYNTAX : result;
}

static CURLcode ldap_sasl_get_message(struct Curl_easy *data,
                                      struct bufref *out)
{
  struct ldap_sasl_ctx *ctx = Curl_meta_get(data, CURL_META_LDAP_SASL);
  if(!ctx)
    return CURLE_FAILED_INIT;
  if(!ctx->servercred || !ctx->servercred->bv_val)
    return CURLE_WEIRD_SERVER_REPLY;
  Curl_bufref_set(out, ctx->servercred->bv_val, ctx->servercred->bv_len, NULL);
  return CURLE_OK;
}

static CURLcode ldap_sasl_send(struct Curl_easy *data, const char *mech,
                               const struct bufref *resp)
{
  struct ldap_sasl_ctx *ctx = Curl_meta_get(data, CURL_META_LDAP_SASL);
  struct berval cred;
  struct berval *pcred = &cred;

  if(!ctx)
    return CURLE_FAILED_INIT;
  if(ctx->servercred) {
    ber_bvfree(ctx->servercred);
    ctx->servercred = NULL;
  }
  cred.bv_val = (char *)CURL_UNCONST(Curl_bufref_ptr(resp));
  cred.bv_len = Curl_bufref_len(resp);
  if(!cred.bv_val)
    pcred = NULL;
  ctx->rc = ldap_sasl_bind_s(ctx->server, NULL, mech, pcred,
                             NULL, NULL, &ctx->servercred);
  data->info.httpcode = ctx->rc;
  if(ctx->rc != LDAP_SUCCESS && ctx->rc != LDAP_SASL_BIND_IN_PROGRESS)
    return ldap_map_error(ctx->rc, CURLE_LOGIN_DENIED);
  return CURLE_OK;
}

static CURLcode ldap_sasl_cancel(struct Curl_easy *data, const char *mech)
{
  struct ldap_sasl_ctx *ctx = Curl_meta_get(data, CURL_META_LDAP_SASL);
  (void)mech;
  if(!ctx)
    return CURLE_FAILED_INIT;
  if(ctx->servercred) {
    ber_bvfree(ctx->servercred);
    ctx->servercred = NULL;
  }
  ctx->rc = ldap_sasl_bind_s(ctx->server, NULL, LDAP_SASL_NULL, NULL,
                             NULL, NULL, &ctx->servercred);
  return CURLE_OK;
}

static const struct SASLproto saslldap_legacy = {
  "ldap",
  ldap_sasl_send,
  ldap_sasl_send,
  ldap_sasl_cancel,
  ldap_sasl_get_message,
  0,
  LDAP_SASL_BIND_IN_PROGRESS,
  LDAP_SUCCESS,
  SASL_AUTH_NONE,
  0
};

static CURLcode ldap_perform_sasl(struct Curl_easy *data, LDAP *server,
                                  struct SASL *sasl)
{
  static const char * const attrs[] = { "supportedSASLMechanisms", NULL };
  LDAPMessage *res = NULL;
  LDAPMessage *entry;
  struct ldap_sasl_ctx *ctx;
  saslprogress progress = SASL_IDLE;
  CURLcode result = CURLE_OK;
  int rc;

  rc = ldap_search_s(server, "", LDAP_SCOPE_BASE, "(objectclass=*)",
                     (char **)CURL_UNCONST(attrs), 0, &res);
  data->info.httpcode = rc;
  if(rc != LDAP_SUCCESS && rc != LDAP_SIZELIMIT_EXCEEDED &&
     rc != LDAP_NO_RESULTS_RETURNED) {
    if(res)
      ldap_msgfree(res);
    return ldap_map_error(rc, CURLE_LOGIN_DENIED);
  }

  for(entry = ldap_first_entry(server, res); entry;
      entry = ldap_next_entry(server, entry)) {
    BerElement *ber = NULL;
    char *attr;
    for(attr = ldap_first_attribute(server, entry, &ber); attr;
        attr = ldap_next_attribute(server, entry, ber)) {
      BerValue **vals = ldap_get_values_len(server, entry, attr);
      if(vals) {
        int i;
        for(i = 0; vals[i]; i++) {
          size_t llen;
          unsigned short mech =
            Curl_sasl_decode_mech(vals[i]->bv_val, vals[i]->bv_len, &llen);
          if(vals[i]->bv_len == llen)
            sasl->authmechs |= mech;
        }
        ldap_value_free_len(vals);
      }
      ldap_memfree(attr);
    }
    if(ber)
      ber_free(ber, 0);
  }
  if(res)
    ldap_msgfree(res);

  if(!Curl_sasl_can_authenticate(sasl, data))
    return CURLE_LOGIN_DENIED;

  ctx = curlx_calloc(1, sizeof(*ctx));
  if(!ctx)
    return CURLE_OUT_OF_MEMORY;
  ctx->server = server;
  result = Curl_meta_set(data, CURL_META_LDAP_SASL, ctx, ldap_sasl_ctx_dtor);
  if(result)
    return result;

  result = Curl_sasl_start(sasl, data, TRUE, &progress);
  if(!result && progress != SASL_INPROGRESS)
    result = Curl_sasl_is_blocked(sasl, data);

  while(!result && progress == SASL_INPROGRESS)
    result = Curl_sasl_continue(sasl, data, ctx->rc, &progress);

  if(!result && progress == SASL_IDLE)
    result = CURLE_LOGIN_DENIED;

  Curl_meta_remove(data, CURL_META_LDAP_SASL);
  return result;
}
#endif

static CURLcode show_vals(struct Curl_easy *data, BerValue **vals,
                          const char *attr)
{
  CURLcode result = CURLE_OK;
  int i;
  size_t attr_len = strlen(attr);

  /* An attribute type has no base64 form in LDIF, so a type carrying control
     bytes (CR/LF etc.) would let a hostile server inject lines. A conformant
     type name never contains them, so reject it. */
  if(ldap_str_needs_base64(attr, attr_len)) {
    failf(data, "LDAP local: attribute type contains illegal bytes");
    return CURLE_WEIRD_SERVER_REPLY;
  }

  for(i = 0; vals[i] && !result; i++) {
    result = Curl_client_write(data, CLIENTWRITE_BODY, "\t", 1);
    if(!result)
      result = Curl_client_write(data, CLIENTWRITE_BODY, attr, attr_len);
    if(!result)
      result = Curl_client_write(data, CLIENTWRITE_BODY, ":", 1);

    if(result)
      break;

    if(ldap_value_needs_base64(attr, attr_len, vals[i])) {
      char *val_b64 = NULL;
      size_t val_b64_sz = 0;

      /* Binary attribute, encode to base64. */
      if(vals[i]->bv_len)
        result = curlx_base64_encode((uint8_t *)vals[i]->bv_val,
                                     vals[i]->bv_len,
                                     &val_b64, &val_b64_sz);
      if(!result)
        result = Curl_client_write(data, CLIENTWRITE_BODY, ": ", 2);
      if(!result && val_b64_sz)
        result = Curl_client_write(data, CLIENTWRITE_BODY, val_b64,
                                   val_b64_sz);
      curlx_free(val_b64);
    }
    else {
      result = Curl_client_write(data, CLIENTWRITE_BODY, " ", 1);
      if(!result)
        result = Curl_client_write(data, CLIENTWRITE_BODY,
                                   vals[i]->bv_val, vals[i]->bv_len);
    }

    if(!result)
      result = Curl_client_write(data, CLIENTWRITE_BODY, "\n", 1);
  }
  return result;
}

static CURLcode ldap_do_timeout(struct Curl_easy *data,
                                ldap_timeval_t *tv,
                                timediff_t *timeout_msp)
{
  timediff_t timeout_ms = Curl_timeleft_ms(data);
  if(timeout_ms < 0)
    return CURLE_OPERATION_TIMEDOUT;
  if(timeout_ms > 0) {
#ifdef USE_WIN32_LDAP
    tv->tv_sec = (long)(timeout_ms / 1000);
    tv->tv_usec = (long)((timeout_ms % 1000) * 1000);
#else
    tv->tv_sec = (time_t)(timeout_ms / 1000);
    tv->tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
#endif
  }
  *timeout_msp = timeout_ms;
  return CURLE_OK;
}

static CURLcode ldap_do_ssl(struct Curl_easy *data, LDAP *server)
{
#ifdef HAVE_LDAP_SSL
  struct connectdata *conn = data->conn;
#ifdef USE_WIN32_LDAP
  /* Win32 LDAP uses the Windows CA store to verify certificates */
  ldap_set_option(server, LDAP_OPT_SSL, LDAP_OPT_ON);
  if(!conn->ssl_config.verifypeer) {
    if(conn->ssl_config.verifyhost) {
      failf(data, "LDAP local: host verification cannot be enabled when "
            "peer verification is disabled for Windows native LDAP");
      return CURLE_NOT_BUILT_IN;
    }
    ldap_set_option(server, LDAP_OPT_SERVER_CERTIFICATE,
                    (void *)(uintptr_t)bypass_cert_verify);
  }
  return CURLE_OK;
#elif defined(LDAP_OPT_X_TLS) /* !USE_WIN32_LDAP */
  curl_ldap_num_t rc;
  int ldap_option;
  const char *ldap_ca = conn->ssl_config.CAfile;
  if(conn->ssl_config.verifypeer) {
    /* OpenLDAP SDK supports BASE64 files. */
    if(conn->ssl_config.cert_type &&
       !curl_strequal(conn->ssl_config.cert_type, "PEM")) {
      failf(data, "LDAP local: ERROR OpenLDAP only supports PEM cert-type");
      return CURLE_SSL_CERTPROBLEM;
    }
    if(!ldap_ca) {
      failf(data, "LDAP local: ERROR PEM CA cert not set");
      return CURLE_SSL_CERTPROBLEM;
    }
    infof(data, "LDAP local: using PEM CA cert: %s", ldap_ca);
    rc = ldap_set_option(server, LDAP_OPT_X_TLS_CACERTFILE, ldap_ca);
    if(rc != LDAP_SUCCESS) {
      failf(data, "LDAP local: ERROR setting PEM CA cert: %s",
            ldap_err2string(rc));
      return CURLE_SSL_CERTPROBLEM;
    }
    ldap_option = LDAP_OPT_X_TLS_DEMAND;
  }
  else
    ldap_option = LDAP_OPT_X_TLS_NEVER;

  rc = ldap_set_option(server, LDAP_OPT_X_TLS_REQUIRE_CERT, &ldap_option);
  if(rc != LDAP_SUCCESS) {
    failf(data, "LDAP local: ERROR setting cert verify mode: %s",
          ldap_err2string(rc));
    return CURLE_SSL_CERTPROBLEM;
  }
  ldap_option = LDAP_OPT_X_TLS_HARD;
  rc = ldap_set_option(server, LDAP_OPT_X_TLS, &ldap_option);
  if(rc != LDAP_SUCCESS) {
    failf(data, "LDAP local: ERROR setting SSL/TLS mode: %s",
          ldap_err2string(rc));
    return CURLE_SSL_CERTPROBLEM;
  }
#ifdef LDAP_OPT_X_TLS_NEWCTX
  ldap_option = 0;
  rc = ldap_set_option(server, LDAP_OPT_X_TLS_NEWCTX, &ldap_option);
  if(rc != LDAP_SUCCESS) {
    failf(data, "LDAP local: ERROR creating TLS context: %s",
          ldap_err2string(rc));
    return CURLE_SSL_CERTPROBLEM;
  }
#endif
  return CURLE_OK;
#else /* !USE_WIN32_LDAP && !LDAP_OPT_X_TLS */
  (void)conn;
  (void)server;
  /* we should probably never come up to here since configure
     should check in first place if we can support LDAP SSL/TLS */
  failf(data, "LDAP local: SSL/TLS not supported with this version "
        "of the OpenLDAP toolkit");
  return CURLE_SSL_CERTPROBLEM;
#endif
#else /* !HAVE_LDAP_SSL */
  (void)data;
  (void)server;
  return CURLE_OK;
#endif /* HAVE_LDAP_SSL */
}

static CURLcode ldap_do_starttls(struct Curl_easy *data, LDAP *server)
{
#if !defined(USE_WIN32_LDAP) && defined(LDAP_OPT_X_TLS)
  struct connectdata *conn = data->conn;
  curl_ldap_num_t rc;
  int ldap_option;
  const char *ldap_ca = conn->ssl_config.CAfile;
  if(conn->ssl_config.verifypeer) {
    if(ldap_ca)
      (void)ldap_set_option(server, LDAP_OPT_X_TLS_CACERTFILE, ldap_ca);
    ldap_option = LDAP_OPT_X_TLS_DEMAND;
  }
  else
    ldap_option = LDAP_OPT_X_TLS_NEVER;
  (void)ldap_set_option(server, LDAP_OPT_X_TLS_REQUIRE_CERT, &ldap_option);
#ifdef LDAP_OPT_X_TLS_NEWCTX
  ldap_option = 0;
  (void)ldap_set_option(server, LDAP_OPT_X_TLS_NEWCTX, &ldap_option);
#endif
  rc = ldap_start_tls_s(server, NULL, NULL);
  data->info.httpcode = (int)rc;
  if(rc != LDAP_SUCCESS && data->set.use_ssl != CURLUSESSL_TRY) {
    failf(data, "LDAP local: StartTLS failed: %s", ldap_err2string(rc));
    return ldap_map_error(rc, CURLE_USE_SSL_FAILED);
  }
  return CURLE_OK;
#else
  (void)server;
  if(data->set.use_ssl > CURLUSESSL_TRY) {
    failf(data, "LDAP local: explicit TLS not supported");
    return CURLE_NOT_BUILT_IN;
  }
  return CURLE_OK;
#endif
}

static CURLcode ldap_do_connect(struct Curl_easy *data,
                                bool ldap_ssl,
                                ldap_timeval_t *ldap_timeout,
                                timediff_t timeout_ms,
                                LDAP **serverp)
{
  CURLcode result;
  struct connectdata *conn = data->conn;
  struct ip_quadruple ipquad;
  bool is_ipv6;
  int ldap_proto = LDAP_VERSION3;
  LDAP *server;
#ifdef USE_WIN32_LDAP
  TCHAR *host;
#else
  char *host;
#endif

  (void)ldap_timeout;
  (void)timeout_ms;

  result = Curl_conn_get_ip_info(data, conn, &is_ipv6, &ipquad);
  if(result)
    return result;

  infof(data, "LDAP local: trying to establish %s connection",
        ldap_ssl ? "encrypted" : "cleartext");

#ifdef USE_WIN32_LDAP
  host = curlx_convert_UTF8_to_tchar(conn->origin->hostname);
  if(!host)
    return CURLE_OUT_OF_MEMORY;
  if(ldap_ssl)
    server = ldap_sslinit(host, (curl_ldap_num_t)ipquad.remote_port, 1);
  else
    server = ldap_init(host, (curl_ldap_num_t)ipquad.remote_port);
  curlx_free(host);
#else
  host = conn->origin->hostname;
  server = ldap_init(host, (curl_ldap_num_t)ipquad.remote_port);
#endif
  if(!server) {
    failf(data, "LDAP: cannot setup connect to %s:%u",
          conn->origin->user_hostname, ipquad.remote_port);
    return CURLE_COULDNT_CONNECT;
  }

#if !defined(USE_WIN32_LDAP) && defined(LDAP_OPT_NETWORK_TIMEOUT)
  ldap_set_option(server, LDAP_OPT_NETWORK_TIMEOUT, ldap_timeout);
#endif
#if !defined(USE_WIN32_LDAP) && defined(LDAP_OPT_TIMEOUT)
  if(timeout_ms > 0)
    ldap_set_option(server, LDAP_OPT_TIMEOUT, ldap_timeout);
#endif
  ldap_set_option(server, LDAP_OPT_PROTOCOL_VERSION, &ldap_proto);

  /* Do not chase referrals. */
  ldap_set_option(server, LDAP_OPT_REFERRALS, LDAP_OPT_OFF);

#if defined(LDAP_OPT_SOCKBUF) && defined(LBER_SB_OPT_SET_MAX_INCOMING)
  {
    ber_len_t max = 256 * 1024;
    Sockbuf *sb = NULL;
    if((ldap_get_option(server, LDAP_OPT_SOCKBUF, &sb) == LDAP_OPT_SUCCESS) &&
       sb)
      (void)ber_sockbuf_ctrl(sb, LBER_SB_OPT_SET_MAX_INCOMING, &max);
  }
#endif

  if(ldap_ssl)
    result = ldap_do_ssl(data, server);
  else if(data->set.use_ssl)
    result = ldap_do_starttls(data, server);

  if(result) {
    ldap_unbind_s(server);
    return result;
  }

  *serverp = server;
  return CURLE_OK;
}

static CURLcode ldap_do_bind(struct Curl_easy *data,
                             LDAP *server,
                             bool ldap_ssl)
{
  const char *user = data->state.creds ? data->state.creds->user : NULL;
  const char *passwd = data->state.creds ? data->state.creds->passwd : NULL;
  curl_ldap_num_t rc;

#ifdef USE_WIN32_LDAP
  rc = ldap_win_bind(data, server, user, passwd);
#else
  rc = ldap_simple_bind_s(server, user, passwd);
#endif
  data->info.httpcode = (int)rc;
  if(!ldap_ssl && rc == LDAP_PROTOCOL_ERROR) {
    int ldap_proto = LDAP_VERSION2;
    ldap_set_option(server, LDAP_OPT_PROTOCOL_VERSION, &ldap_proto);
#ifdef USE_WIN32_LDAP
    rc = ldap_win_bind(data, server, user, passwd);
#else
    rc = ldap_simple_bind_s(server, user, passwd);
#endif
    data->info.httpcode = (int)rc;
  }
  if(rc != LDAP_SUCCESS) {
#ifdef USE_WIN32_LDAP
    failf(data, "LDAP local: bind via ldap_win_bind %s",
          ldap_err2string(rc));
#else
    char *diag = NULL;
#ifdef LDAP_OPT_DIAGNOSTIC_MESSAGE
    (void)ldap_get_option(server, LDAP_OPT_DIAGNOSTIC_MESSAGE, &diag);
#endif
    failf(data, "LDAP local: bind via ldap_simple_bind_s %s%s%s",
          ldap_err2string(rc), diag ? ": " : "", diag ? diag : "");
    if(diag)
      ldap_memfree(diag);
#endif
    return ldap_map_error(rc, data->state.creds ?
                          CURLE_LOGIN_DENIED : CURLE_LDAP_CANNOT_BIND);
  }
  return CURLE_OK;
}

static CURLcode ldap_do_dn(struct Curl_easy *data,
                           LDAP *server,
                           LDAPMessage *entry)
{
  CURLcode result = CURLE_OK;
  char *name = NULL;
#ifdef USE_WIN32_LDAP
  TCHAR *dn = ldap_get_dn(server, entry);
  if(dn)
    name = curlx_convert_tchar_to_UTF8(dn);
#else
  char *dn = name = ldap_get_dn(server, entry);
#endif

  if(!name)
    result = dn ? CURLE_OUT_OF_MEMORY : CURLE_FAILED_INIT;
  else {
    size_t name_len = strlen(name);
    if(ldap_str_needs_base64(name, name_len)) {
      char *dn_b64 = NULL;
      size_t dn_b64_sz = 0;

      /* A DN with e.g. CR/LF would inject LDIF lines, so encode it */
      result = curlx_base64_encode((uint8_t *)name, name_len,
                                   &dn_b64, &dn_b64_sz);
      if(!result)
        result = Curl_client_write(data, CLIENTWRITE_BODY, "DN:: ", 5);
      if(!result)
        result = Curl_client_write(data, CLIENTWRITE_BODY, dn_b64, dn_b64_sz);
      curlx_free(dn_b64);
    }
    else {
      result = Curl_client_write(data, CLIENTWRITE_BODY, "DN: ", 4);
      if(!result)
        result = Curl_client_write(data, CLIENTWRITE_BODY, name, name_len);
    }
    if(!result)
      result = Curl_client_write(data, CLIENTWRITE_BODY, "\n", 1);
  }
  FREE_ON_WINLDAP(name);
  ldap_memfree(dn);
  return result;
}

static CURLcode ldap_do_entry(struct Curl_easy *data,
                              LDAP *server,
                              LDAPMessage *entry)
{
  CURLcode result;
  BerElement *ber = NULL;
#ifdef USE_WIN32_LDAP
  TCHAR *attribute;
#else
  char *attribute;
#endif

  result = ldap_do_dn(data, server, entry);
  if(result)
    return result;

  /* Get the attributes and write them to the client */
  for(attribute = ldap_first_attribute(server, entry, &ber);
      attribute;
      attribute = ldap_next_attribute(server, entry, ber)) {
    BerValue **vals;
#ifdef USE_WIN32_LDAP
    char *attr = curlx_convert_tchar_to_UTF8(attribute);
    if(!attr) {
      ldap_memfree(attribute);
      result = CURLE_OUT_OF_MEMORY;
      break;
    }
#else
    char *attr = attribute;
#endif
    vals = ldap_get_values_len(server, entry, attribute);
    if(vals) {
      result = show_vals(data, vals, attr);
      /* Free memory used to store values */
      ldap_value_free_len(vals);
    }

    /* Free the attribute as we are done with it */
    FREE_ON_WINLDAP(attr);
    ldap_memfree(attribute);

    if(!result)
      result = Curl_client_write(data, CLIENTWRITE_BODY, "\n", 1);
    if(result)
      break;
  }

  if(ber)
    ber_free(ber, 0);

  if(!result)
    result = Curl_client_write(data, CLIENTWRITE_BODY, "\n", 1);
  return result;
}

static CURLcode ldap_do_results(struct Curl_easy *data,
                                LDAP *server,
                                curl_ldap_num_t msgid,
                                ldap_timeval_t *ldap_timeout,
                                curl_ldap_num_t *rcp,
                                int *nump)
{
  CURLcode result = CURLE_OK;
  LDAPMessage *ldapmsg = NULL;
  int num = 0;

  for(;;) {
    curl_ldap_num_t msgtype;
    LDAPMessage *entryIterator;
    timediff_t timeout_ms;

    result = ldap_do_timeout(data, ldap_timeout, &timeout_ms);
    if(result) {
      (void)ldap_abandon(server, msgid);
      break;
    }
    msgtype = ldap_result(server, msgid, LDAP_MSG_ONE,
                          timeout_ms > 0 ? ldap_timeout : NULL, &ldapmsg);
#if !defined(USE_WIN32_LDAP) && defined(LDAP_RES_UNSOLICITED)
    ldap_msgdelete(server, LDAP_RES_UNSOLICITED);
#endif
    if(msgtype == 0) {
      (void)ldap_abandon(server, msgid);
      result = CURLE_OPERATION_TIMEDOUT;
      break;
    }
    if(msgtype == (curl_ldap_num_t)-1 || !ldapmsg) {
      curl_ldap_num_t rc;
#ifdef LDAP_OPT_RESULT_CODE
      (void)ldap_get_option(server, LDAP_OPT_RESULT_CODE, &rc);
#else
      rc = LDAP_OTHER;
#endif
      *rcp = rc;
      failf(data, "LDAP remote: %s", ldap_err2string(rc));
      result = ldap_map_error(rc, CURLE_RECV_ERROR);
      break;
    }

#ifdef LDAP_RES_SEARCH_REFERENCE
    if(msgtype == LDAP_RES_SEARCH_REFERENCE) {
      ldap_msgfree(ldapmsg);
      ldapmsg = NULL;
      continue;
    }
#endif

    if(msgtype == LDAP_RES_SEARCH_RESULT) {
      curl_ldap_num_t rc = ldap_result2error(server, ldapmsg, 0);
      *rcp = rc;
      data->info.httpcode = (int)rc;
      ldap_msgfree(ldapmsg);
      ldapmsg = NULL;
      if(rc != LDAP_SUCCESS && rc != LDAP_SIZELIMIT_EXCEEDED) {
        failf(data, "LDAP remote: %s", ldap_err2string(rc));
        result = ldap_map_error(rc, CURLE_LDAP_SEARCH_FAILED);
      }
      break;
    }

    if(msgtype != LDAP_RES_SEARCH_ENTRY) {
      ldap_msgfree(ldapmsg);
      ldapmsg = NULL;
      continue;
    }

    for(entryIterator = ldap_first_entry(server, ldapmsg);
        entryIterator;
        entryIterator = ldap_next_entry(server, entryIterator), num++) {
      result = ldap_do_entry(data, server, entryIterator);
      if(result) {
        (void)ldap_abandon(server, msgid);
        break;
      }
    }

    ldap_msgfree(ldapmsg);
    ldapmsg = NULL;
    if(result)
      break;
  }

  if(ldapmsg)
    ldap_msgfree(ldapmsg);
  *nump = num;
  return result;
}

static CURLcode ldap_do(struct Curl_easy *data, bool *done)
{
  CURLcode result = CURLE_OK;
  curl_ldap_num_t rc = LDAP_SUCCESS;
  LDAP *server = NULL;
  LDAPURLDesc *ludp = NULL;
  int num = 0;
  struct connectdata *conn = data->conn;
  bool ldap_ssl = Curl_conn_is_ssl(conn);
  timediff_t timeout_ms = 0;
  ldap_timeval_t ldap_timeout = { 10, 0 }; /* 10s connection/search timeout */
  curl_ldap_num_t msgid;
#if !defined(USE_WIN32_LDAP) && defined(LDAP_SASL_BIND_IN_PROGRESS)
  struct SASL sasl;
#endif

  *done = TRUE; /* unconditionally */
  infof(data, "LDAP local: LDAP Vendor = %s ; LDAP Version = %d",
        LDAP_VENDOR_NAME, LDAP_VENDOR_VERSION);
  infof(data, "LDAP local: %s", Curl_bufref_ptr(&data->state.url));

  result = ldap_do_timeout(data, &ldap_timeout, &timeout_ms);
  if(result)
    goto quit;

#if !defined(USE_WIN32_LDAP) && defined(LDAP_SASL_BIND_IN_PROGRESS)
  Curl_sasl_init(&sasl, data, &saslldap_legacy);
  result = ldap_sasl_parse_options(&sasl, conn->options);
  if(result)
    goto quit;
#endif

#ifdef HAVE_LDAP_URL_PARSE
  rc = ldap_url_parse(Curl_bufref_ptr(&data->state.url), &ludp);
#else
  rc = ldap_url_parse_low(data, conn, &ludp);
#endif
  if(rc) {
    failf(data, "Bad LDAP URL: %s", ldap_err2string(rc));
    result = CURLE_URL_MALFORMAT;
    goto quit;
  }

  result = ldap_do_connect(data, ldap_ssl, &ldap_timeout, timeout_ms,
                           &server);
  if(result)
    goto quit;

#if !defined(USE_WIN32_LDAP) && defined(LDAP_SASL_BIND_IN_PROGRESS)
  if(sasl.prefmech != SASL_AUTH_NONE)
    result = ldap_perform_sasl(data, server, &sasl);
  else
#endif
    result = ldap_do_bind(data, server, ldap_ssl);
  if(result)
    goto quit;

  Curl_pgrsReset(data);
  msgid = ldap_search(server, ludp->lud_dn,
                      ludp->lud_scope,
                      ludp->lud_filter, ludp->lud_attrs, 0);
  if(msgid == (curl_ldap_num_t)-1) {
#ifdef USE_WIN32_LDAP
    rc = LdapGetLastError();
#elif defined(LDAP_OPT_RESULT_CODE)
    (void)ldap_get_option(server, LDAP_OPT_RESULT_CODE, &rc);
#else
    rc = LDAP_OTHER;
#endif
    failf(data, "LDAP local: ldap_search %s", ldap_err2string(rc));
    result = ldap_map_error(rc, CURLE_LDAP_SEARCH_FAILED);
    goto quit;
  }

  result = ldap_do_results(data, server, msgid, &ldap_timeout, &rc, &num);

quit:
  LDAP_TRACE(("Received %d entries\n", num));
  if(rc == LDAP_SIZELIMIT_EXCEEDED)
    infof(data, "There are more than %d entries", num);
  if(ludp)
    ldap_free_urldesc(ludp);
  if(server)
    ldap_unbind_s(server);

  /* no data to transfer */
  Curl_xfer_setup_nop(data);
  connclose(conn);

  return result;
}

#ifdef DEBUG_LDAP
static void ldap_trace_low(const char *fmt, ...)
{
  static int do_trace = -1;
  va_list args;

  if(do_trace == -1) {
    const char *env = getenv("CURL_TRACE");
    curl_off_t e = 0;
    if(!curlx_str_number(&env, &e, INT_MAX))
      do_trace = e > 0;
  }
  if(!do_trace)
    return;

  va_start(args, fmt);
  curl_mvfprintf(stderr, fmt, args);
  va_end(args);
}
#endif /* DEBUG_LDAP */

#ifndef HAVE_LDAP_URL_PARSE

/*
 * Return scope-value for a scope-string.
 */
static int str2scope(const char *p)
{
  if(curl_strequal(p, "one"))
    return LDAP_SCOPE_ONELEVEL;
  if(curl_strequal(p, "onetree"))
    return LDAP_SCOPE_ONELEVEL;
  if(curl_strequal(p, "base"))
    return LDAP_SCOPE_BASE;
  if(curl_strequal(p, "sub"))
    return LDAP_SCOPE_SUBTREE;
  if(curl_strequal(p, "subtree"))
    return LDAP_SCOPE_SUBTREE;
  return -1;
}

/* number of entries in the attributes list */
static size_t num_entries(const char *s)
{
  size_t items = 1;

  s = strchr(s, ',');
  while(s) {
    items++;
    s = strchr(s + 1, ',');
  }
  return items;
}

/*
 * Break apart the pieces of an LDAP URL.
 * Syntax:
 *   ldap://<hostname>:<port>/<base_dn>?<attributes>?<scope>?<filter>?<ext>
 *
 * <hostname> already known from 'conn->origin->hostname'.
 * <port>     already known from 'conn->origin->port'.
 * extract the rest from 'data->state.path+1'. All fields are optional.
 * e.g.
 *   ldap://<hostname>:<port>/?<attributes>?<scope>?<filter>
 * yields ludp->lud_dn = "".
 *
 * Defined in RFC4516 section 2.
 */
static curl_ldap_num_t ldap_url_parse2_low(struct Curl_easy *data,
                                           const struct connectdata *conn,
                                           LDAPURLDesc *ludp)
{
  curl_ldap_num_t rc = LDAP_SUCCESS;
  char *p;
  char *path;
  char *q = NULL;
  char *query = NULL;
  size_t i;

  if(!data ||
     !data->state.up.path ||
     data->state.up.path[0] != '/' ||
     ((data->state.origin->scheme != &Curl_scheme_ldap) &&
      (data->state.origin->scheme != &Curl_scheme_ldaps)))
    return LDAP_INVALID_SYNTAX;

  ludp->lud_scope = LDAP_SCOPE_BASE;
  ludp->lud_port  = conn->origin->port;
  ludp->lud_host  = conn->origin->hostname;

  /* Duplicate the path */
  p = path = curlx_strdup(data->state.up.path + 1);
  if(!path)
    return LDAP_NO_MEMORY;

  /* Duplicate the query if present */
  if(data->state.up.query) {
    q = query = curlx_strdup(data->state.up.query);
    if(!query) {
      curlx_free(path);
      return LDAP_NO_MEMORY;
    }
  }

  /* Parse the DN (Distinguished Name) */
  if(*p) {
    char *dn = p;
    char *unescaped;
    CURLcode result;

    LDAP_TRACE(("DN '%s'\n", dn));

    /* Unescape the DN */
    result = Curl_urldecode(dn, 0, &unescaped, NULL, REJECT_ZERO);
    if(result) {
      rc = LDAP_NO_MEMORY;

      goto quit;
    }

#ifdef USE_WIN32_LDAP
    /* Convert the unescaped string to a tchar */
    ludp->lud_dn = curlx_convert_UTF8_to_tchar(unescaped);

    /* Free the unescaped string as we are done with it */
    curlx_free(unescaped);

    if(!ludp->lud_dn) {
      rc = LDAP_NO_MEMORY;

      goto quit;
    }
#else
    ludp->lud_dn = unescaped;
#endif
  }

  p = q;
  if(!p)
    goto quit;

  /* Parse the attributes. skip "??" */
  q = strchr(p, '?');
  if(q)
    *q++ = '\0';

  if(*p) {
    size_t count = num_entries(p); /* at least one */
    const char *atp = p;

    /* Allocate our array (+1 for the NULL entry) */
#ifdef USE_WIN32_LDAP
    ludp->lud_attrs = curlx_calloc(count + 1, sizeof(TCHAR *));
#else
    ludp->lud_attrs = curlx_calloc(count + 1, sizeof(char *));
#endif
    if(!ludp->lud_attrs) {
      rc = LDAP_NO_MEMORY;
      goto quit;
    }

    for(i = 0; i < count; i++) {
      char *unescaped;
      CURLcode result;
      struct Curl_str out;

      if(curlx_str_until(&atp, &out, 1024, ','))
        break;

      LDAP_TRACE(("attr[%zu] '%.*s'\n", i, (int)out.len, out.str));

      /* Unescape the attribute */
      result = Curl_urldecode(out.str, out.len, &unescaped, NULL, REJECT_ZERO);
      if(result) {
        rc = LDAP_NO_MEMORY;
        goto quit;
      }

#ifdef USE_WIN32_LDAP
      /* Convert the unescaped string to a tchar */
      ludp->lud_attrs[i] = curlx_convert_UTF8_to_tchar(unescaped);

      /* Free the unescaped string as we are done with it */
      curlx_free(unescaped);

      if(!ludp->lud_attrs[i]) {
        rc = LDAP_NO_MEMORY;
        goto quit;
      }
#else
      ludp->lud_attrs[i] = unescaped;
#endif

      ludp->lud_attrs_dups++;
      if(curlx_str_single(&atp, ','))
        break;
    }
  }

  p = q;
  if(!p)
    goto quit;

  /* Parse the scope. skip "??" */
  q = strchr(p, '?');
  if(q)
    *q++ = '\0';

  if(*p) {
    ludp->lud_scope = str2scope(p);
    if(ludp->lud_scope == -1) {
      rc = LDAP_INVALID_SYNTAX;

      goto quit;
    }
    LDAP_TRACE(("scope %d\n", ludp->lud_scope));
  }

  p = q;
  if(!p)
    goto quit;

  /* Parse the filter */
  q = strchr(p, '?');
  if(q)
    *q++ = '\0';

  if(*p) {
    char *filter = p;
    char *unescaped;
    CURLcode result;

    LDAP_TRACE(("filter '%s'\n", filter));

    /* Unescape the filter */
    result = Curl_urldecode(filter, 0, &unescaped, NULL, REJECT_CTRL);
    if(result) {
      rc = LDAP_NO_MEMORY;

      goto quit;
    }

#ifdef USE_WIN32_LDAP
    /* Convert the unescaped string to a tchar */
    ludp->lud_filter = curlx_convert_UTF8_to_tchar(unescaped);

    /* Free the unescaped string as we are done with it */
    curlx_free(unescaped);

    if(!ludp->lud_filter) {
      rc = LDAP_NO_MEMORY;

      goto quit;
    }
#else
    ludp->lud_filter = unescaped;
#endif
  }

  p = q;
  if(p && !*p) {
    rc = LDAP_INVALID_SYNTAX;

    goto quit;
  }

quit:
  curlx_free(path);
  curlx_free(query);

  return rc;
}

static curl_ldap_num_t ldap_url_parse_low(struct Curl_easy *data,
                                          const struct connectdata *conn,
                                          LDAPURLDesc **ludpp)
{
  LDAPURLDesc *ludp = curlx_calloc(1, sizeof(*ludp));
  curl_ldap_num_t rc;

  *ludpp = NULL;
  if(!ludp)
    return LDAP_NO_MEMORY;

  rc = ldap_url_parse2_low(data, conn, ludp);
  if(rc != LDAP_SUCCESS) {
    ldap_free_urldesc_low(ludp);
    ludp = NULL;
  }
  *ludpp = ludp;
  return rc;
}

static void ldap_free_urldesc_low(LDAPURLDesc *ludp)
{
  if(!ludp)
    return;

  curlx_free(ludp->lud_dn);
  curlx_free(ludp->lud_filter);

  if(ludp->lud_attrs) {
    size_t i;
    for(i = 0; i < ludp->lud_attrs_dups; i++) {
      curlx_free(ludp->lud_attrs[i]);
    }
    curlx_free(ludp->lud_attrs);
  }

  curlx_free(ludp);
}
#endif /* !HAVE_LDAP_URL_PARSE */

void Curl_ldap_version(char *buf, size_t bufsz)
{
#ifdef USE_WIN32_LDAP
  curl_msnprintf(buf, bufsz, "WinLDAP");
#elif defined(LDAP_OPT_X_TLS_PASSPHRASE)
  /* Skip querying version for Apple's OpenLDAP fork. It was reported to make
     DNS/network requests during the process, which in cases can take a long
     time. The returned version is 2.4.28 in all known OS releases. */
  curl_msnprintf(buf, bufsz, "AppleLDAP");
#else
  static const char flavor[] = "";
  LDAPAPIInfo api;
  api.ldapai_info_version = LDAP_API_INFO_VERSION;

  /* Comparing against 0, as different platforms
     disagree on the success define name */
  if(ldap_get_option(NULL, LDAP_OPT_API_INFO, &api) == 0) {
    unsigned int patch = (unsigned int)(api.ldapai_vendor_version % 100);
    unsigned int major = (unsigned int)(api.ldapai_vendor_version / 10000);
    unsigned int minor =
      (((unsigned int)api.ldapai_vendor_version - (major * 10000))
       - patch) / 100;
#ifdef __OS400__
    curl_msnprintf(buf, bufsz, "IBMLDAP/%u.%u.%u", major, minor, patch);
    ldap_value_free(api.ldapai_extensions);
    (void)flavor;
#else
    curl_msnprintf(buf, bufsz, "%s/%u.%u.%u%s",
                   api.ldapai_vendor_name, major, minor, patch, flavor);
    ldap_memfree(api.ldapai_vendor_name);
    ber_memvfree((void **)api.ldapai_extensions);
#endif
  }
  else
    curl_msnprintf(buf, bufsz, "LDAP/1");
#endif /* USE_WIN32_LDAP */
}

/*
 * LDAP protocol handler.
 */
const struct Curl_protocol Curl_protocol_ldap = {
  ZERO_NULL,                            /* setup_connection */
  ZERO_NULL,                            /* setup_filters */
  ldap_do,                              /* do_it */
  ZERO_NULL,                            /* done */
  ZERO_NULL,                            /* do_more */
  ZERO_NULL,                            /* connect_it */
  ZERO_NULL,                            /* connecting */
  ZERO_NULL,                            /* doing */
  ZERO_NULL,                            /* proto_pollset */
  ZERO_NULL,                            /* doing_pollset */
  ZERO_NULL,                            /* domore_pollset */
  ZERO_NULL,                            /* perform_pollset */
  ZERO_NULL,                            /* disconnect */
  ZERO_NULL,                            /* write_resp */
  ZERO_NULL,                            /* write_resp_hd */
  ZERO_NULL,                            /* connection_is_dead */
  ZERO_NULL,                            /* attach connection */
  ZERO_NULL,                            /* follow */
};

#if defined(CURL_HAVE_DIAG) && defined(__APPLE__)
#pragma GCC diagnostic pop
#endif

#endif /* !CURL_DISABLE_LDAP && !USE_OPENLDAP */
