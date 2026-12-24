/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | | |_) | |
 *                            | (__| |_| |  _ <| |___
 *                             \___|\___/|_| \_\_____|
 *
 * Copyright (C) Simon Josefsson, <simon@josefsson.org>, et al.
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
 * RFC5802 SCRAM-SHA-1 authentication
 *
 ***************************************************************************/
#include "curl_setup.h"

#ifdef USE_GSASL

#include "vauth/vauth.h"
#include "curl_trc.h"

#include <gsasl.h>

#if GSASL_VERSION_NUMBER < 0x010600
#error "libgsasl 1.6.0 or greater required"
#endif

/* libgsasl runs all the PBKDF2 rounds a SCRAM server asks for within a single
   blocking gsasl_step() call, so refuse counts that take too long. */
#define MAX_SCRAM_ITER 1000000

/*
 * Check the iteration count ("i=" attribute) of a SCRAM challenge. The
 * challenge is binary data from the server and may hold null bytes, so it is
 * scanned by length. Returns FALSE for a count that is not a plain decimal
 * number or that is larger than MAX_SCRAM_ITER.
 */
static bool scram_iter_check(const struct bufref *chlg)
{
  const char *attr = Curl_bufref_ptr(chlg);
  size_t len = Curl_bufref_len(chlg);

  while(len) {
    const char *sep = memchr(attr, ',', len);
    size_t alen = sep ? (size_t)(sep - attr) : len;

    if((alen >= 2) && (attr[0] == 'i') && (attr[1] == '=')) {
      unsigned int iter = 0;
      size_t i;

      if(alen == 2)
        return FALSE;
      for(i = 2; i < alen; i++) {
        if(!ISDIGIT(attr[i]))
          return FALSE;
        iter = (iter * 10) + (unsigned int)(attr[i] - '0');
        if(iter > MAX_SCRAM_ITER)
          return FALSE;
      }
    }
    if(!sep)
      break;
    attr = sep + 1;
    len -= alen + 1;
  }
  return TRUE;
}

bool Curl_auth_gsasl_is_supported(struct Curl_easy *data,
                                  const char *mech,
                                  struct gsasldata *gsasl)
{
  int res;

  Curl_auth_gsasl_cleanup(gsasl);

  res = gsasl_init(&gsasl->ctx);
  if(res != GSASL_OK) {
    failf(data, "gsasl init: %s", gsasl_strerror(res));
    return FALSE;
  }

  res = gsasl_client_start(gsasl->ctx, mech, &gsasl->client);
  if(res != GSASL_OK) {
    gsasl_done(gsasl->ctx);
    gsasl->ctx = NULL;
    return FALSE;
  }

  return TRUE;
}

CURLcode Curl_auth_gsasl_start(struct Curl_easy *data,
                               struct Curl_creds *creds,
                               struct gsasldata *gsasl)
{
#if GSASL_VERSION_NUMBER >= 0x010b00
  int res;
  res =
#endif
    gsasl_property_set(gsasl->client, GSASL_AUTHID, creds->user);
#if GSASL_VERSION_NUMBER >= 0x010b00
  if(res != GSASL_OK) {
    failf(data, "setting AUTHID failed: %s", gsasl_strerror(res));
    return CURLE_OUT_OF_MEMORY;
  }
#endif

#if GSASL_VERSION_NUMBER >= 0x010b00
  res =
#endif
    gsasl_property_set(gsasl->client, GSASL_PASSWORD, creds->passwd);
#if GSASL_VERSION_NUMBER >= 0x010b00
  if(res != GSASL_OK) {
    failf(data, "setting PASSWORD failed: %s", gsasl_strerror(res));
    return CURLE_OUT_OF_MEMORY;
  }
#endif

  (void)data;

  return CURLE_OK;
}

CURLcode Curl_auth_gsasl_token(struct Curl_easy *data,
                               const struct bufref *chlg,
                               struct gsasldata *gsasl,
                               struct bufref *out)
{
  int res;
  char *response;
  size_t outlen;

  if(!scram_iter_check(chlg)) {
    failf(data, "SCRAM: bad or too large iteration count");
    return CURLE_AUTH_ERROR;
  }

  res = gsasl_step(gsasl->client, Curl_bufref_ptr(chlg), Curl_bufref_len(chlg),
                   &response, &outlen);
  if(res != GSASL_OK && res != GSASL_NEEDS_MORE) {
    failf(data, "GSASL step: %s", gsasl_strerror(res));
    return CURLE_BAD_CONTENT_ENCODING;
  }

  Curl_bufref_set(out, response, outlen, gsasl_free);
  return CURLE_OK;
}

void Curl_auth_gsasl_cleanup(struct gsasldata *gsasl)
{
  gsasl_finish(gsasl->client);
  gsasl->client = NULL;

  gsasl_done(gsasl->ctx);
  gsasl->ctx = NULL;
}
#endif
