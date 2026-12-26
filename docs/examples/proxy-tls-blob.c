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
/* <DESC>
 * Provide HTTPS proxy CA, issuer, client cert, and key from memory blobs.
 * </DESC>
 */
#include <stdio.h>
#include <string.h>

#include <curl/curl.h>

/* Replace with actual PEM-encoded certificates and key */
static char proxy_ca_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIB/TCCAZSgAwIBAgIUQ4hO7G+Z+7y4G+Q5fK1u0y2K3MwwCgYIKoZIzj0EAwIw\n"
  "-----END CERTIFICATE-----\n";

static char proxy_client_cert_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIB/TCCAZSgAwIBAgIUQ4hO7G+Z+7y4G+Q5fK1u0y2K3MwwCgYIKoZIzj0EAwIw\n"
  "-----END CERTIFICATE-----\n";

static char proxy_client_key_pem[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg0123456789abcdef\n"
  "-----END PRIVATE KEY-----\n";

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init(CURL_GLOBAL_ALL);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    struct curl_blob ca_blob;
    struct curl_blob cert_blob;
    struct curl_blob key_blob;

    ca_blob.data = (void *)proxy_ca_pem;
    ca_blob.len = strlen(proxy_ca_pem);
    ca_blob.flags = CURL_BLOB_COPY;

    cert_blob.data = (void *)proxy_client_cert_pem;
    cert_blob.len = strlen(proxy_client_cert_pem);
    cert_blob.flags = CURL_BLOB_COPY;

    key_blob.data = (void *)proxy_client_key_pem;
    key_blob.len = strlen(proxy_client_key_pem);
    key_blob.flags = CURL_BLOB_COPY;

    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
    curl_easy_setopt(curl, CURLOPT_PROXY, "https://proxy.example.com:8443");

    /* Provide HTTPS proxy CA, issuer cert, client cert, and key from memory */
    curl_easy_setopt(curl, CURLOPT_PROXY_CAINFO_BLOB, &ca_blob);
    curl_easy_setopt(curl, CURLOPT_PROXY_ISSUERCERT_BLOB, &ca_blob);
    curl_easy_setopt(curl, CURLOPT_PROXY_SSLCERT_BLOB, &cert_blob);
    curl_easy_setopt(curl, CURLOPT_PROXY_SSLKEY_BLOB, &key_blob);

    result = curl_easy_perform(curl);
    if(result != CURLE_OK)
      fprintf(stderr, "curl_easy_perform() failed: %s\n",
              curl_easy_strerror(result));

    /* always cleanup */
    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  return (int)result;
}
