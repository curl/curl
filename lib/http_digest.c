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
#include "curl_setup.h"

#if !defined(CURL_DISABLE_HTTP) && !defined(CURL_DISABLE_DIGEST_AUTH)

#include "urldata.h"
#include "curl_trc.h"
#include "strcase.h"
#include "vauth/vauth.h"
#include "http_digest.h"
#include "curlx/strparse.h"

static void digest_free(struct digestdata **digestp)
{
  if(*digestp) {
    Curl_auth_digest_cleanup(*digestp);
    curlx_safefree(*digestp);
  }
}

static bool digest_has_challenge(const struct digestdata *digest)
{
  if(!digest)
    return FALSE;
#ifdef USE_WINDOWS_SSPI
  return !!digest->input_token;
#else
  return !!digest->nonce;
#endif
}

/* Flush the Digest state if it was created for a different origin or with
   different credentials than the ones now in use, then link the current
   ones. */
static void digest_flush_stale(struct Curl_easy *data,
                               struct digestdata **digestp,
                               struct Curl_peer *peer,
                               struct Curl_creds *creds)
{
  struct digestdata *digest = *digestp;
  bool flush = FALSE;

  if(!digest)
    return;

  if(!digest->origin || !Curl_peer_equal(peer, digest->origin)) {
    CURL_TRC_M(data, "http_digest, reset on peer change to %s:%u",
               peer ? peer->hostname : "-",
               (unsigned int)(peer ? peer->port : 0));
    flush = TRUE;
  }
  else if(digest->creds && !Curl_creds_same(creds, digest->creds)) {
    CURL_TRC_M(data, "http_digest, reset on creds change to %s",
               creds ? creds->user : "-");
    flush = TRUE;
  }

  if(flush) {
    /* flush Digest state */
    digest_free(digestp);
    return;
  }

  Curl_peer_link(&digest->origin, peer);
  Curl_creds_link(&digest->creds, creds);
}

/* Test example headers:

   WWW-Authenticate: Digest realm="testrealm", nonce="1053604598"
   Proxy-Authenticate: Digest realm="testrealm", nonce="1053604598"
 */
CURLcode Curl_input_digest(struct Curl_easy *data,
                           bool proxy,
                           const char *header) /* rest of the *-authenticate:
                                                  header */
{
  /* Point to the correct struct pointer with this */
  struct digestdata **digestp;
  struct Curl_peer *origin = NULL;
  CURLcode result;

  if(proxy) {
#ifdef CURL_DISABLE_PROXY
    (void)data;
    (void)header;
    return CURLE_OK;  /* just ignore such a header without proxy support */
#else
    digestp = &data->state.proxydigest;
    origin = data->conn->http_proxy.peer;
#endif
  }
  else {
    digestp = &data->state.digest;
    origin = data->state.origin;
  }

  if(!checkprefix("Digest", header) || !ISBLANK(header[6])) {
    digest_free(digestp);
    return CURLE_AUTH_ERROR;
  }

  header += CURL_CSTRLEN("Digest");
  curlx_str_passblanks(&header);

  /* Flush state that was created for a different origin. The SSPI decoder
     takes a challenge that arrives while it holds one as the rejection of
     its response and keeps that state, which then must not get tied to this
     origin below. */
  if(*digestp &&
     (!(*digestp)->origin || !Curl_peer_equal(origin, (*digestp)->origin)))
    Curl_auth_digest_cleanup(*digestp);

  if(!*digestp) {
    *digestp = curlx_calloc(1, sizeof(**digestp));
    if(!*digestp)
      return CURLE_OUT_OF_MEMORY;
  }

  /* This resets the digest struct before decoding, except with SSPI when it
     already holds a challenge and this one is not marked stale */
  result = Curl_auth_decode_digest_http_message(header, *digestp);
  if(result == CURLE_OUT_OF_MEMORY || !digest_has_challenge(*digestp)) {
    digest_free(digestp);
    return result;
  }

  /* Remember only the peer, the data we take in has no relation to creds
   * at this time. We can use it even if creds change. */
  Curl_peer_link(&(*digestp)->origin, origin);
  return result;
}

CURLcode Curl_output_digest(struct Curl_easy *data,
                            struct Curl_creds *creds,
                            const char *hd_name,
                            bool proxy,
                            const unsigned char *request,
                            const unsigned char *uripath)
{
  struct Curl_peer *origin = NULL;
  CURLcode result;
  char *response;
  size_t len;
  /* Point to the address of the pointer that holds the header. */
  char **pauth_hd;
  /* Point to the correct struct pointer with this */
  struct digestdata **digestp;
  struct auth *authp;

  if(proxy) {
#ifdef CURL_DISABLE_PROXY
    return CURLE_NOT_BUILT_IN;
#else
    digestp = &data->state.proxydigest;
    origin = data->conn->http_proxy.peer;
    pauth_hd = &data->req.hd_proxy_auth;
    authp = &data->state.authproxy;
#endif
  }
  else {
    DEBUGASSERT(data->state.origin);
    digestp = &data->state.digest;
    origin = data->state.origin;
    pauth_hd = &data->req.hd_auth;
    authp = &data->state.authhost;
  }

  digest_flush_stale(data, digestp, origin, creds);
  curlx_safefree(*pauth_hd);

  if(!digest_has_challenge(*digestp)) {
    authp->done = FALSE;
    return CURLE_OK;
  }

  result = Curl_auth_create_digest_http_message(data, creds, request,
                                                uripath, *digestp,
                                                &response, &len);
  if(result)
    return result;

  *pauth_hd = curl_maprintf("%s: Digest %s\r\n", hd_name, response);
  curlx_free(response);
  if(!*pauth_hd)
    return CURLE_OUT_OF_MEMORY;

  authp->done = TRUE;

  return CURLE_OK;
}

void Curl_http_auth_cleanup_digest_one(struct Curl_easy *data, bool proxy)
{
  if(proxy) {
#ifndef CURL_DISABLE_PROXY
    digest_free(&data->state.proxydigest);
#else
    (void)data;
#endif
  }
  else
    digest_free(&data->state.digest);
}

void Curl_http_auth_cleanup_digest(struct Curl_easy *data)
{
  digest_free(&data->state.digest);
#ifndef CURL_DISABLE_PROXY
  digest_free(&data->state.proxydigest);
#endif
}

#endif
