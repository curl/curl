#ifndef HEADER_CURL_VDNS_RESOLV_BASE_H
#define HEADER_CURL_VDNS_RESOLV_BASE_H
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

struct addrinfo;
struct Curl_easy;

#ifdef HAVE_GETADDRINFO
#define RESOLVER_ENOMEM  EAI_MEMORY  /* = WSA_NOT_ENOUGH_MEMORY on Windows */
#else
#define RESOLVER_ENOMEM  SOCKENOMEM
#endif

struct resolv_base_result {
  struct Curl_addrinfo *res;
  int sockerr;
  BIT(negative); /* resolver answered that the name does not exist */
};

/* Do an address resolve of given name, etc. with the basic mechanisms
 * the platform offers. */
void Curl_resolv_base_do(struct resolv_base_result *r,
                         const char *hostname,
                         uint16_t port,
                         uint8_t dns_queries,
                         uint8_t transport);

#endif /* HEADER_CURL_VDNS_RESOLV_BASE_H */
