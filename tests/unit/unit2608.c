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
#include "urldata.h"
#include "cfilters.h"
#include "curl_addrinfo.h"
#include "multiif.h"
#include "progress.h"
#include "vdns/cf-dns.h"
#include "vdns/dnscache.h"
#include "vdns/httpsrr.h"

static void t2608_options(struct Curl_easy *easy)
{
  struct Curl_easy *dup = NULL;
  CURLcode result;

  fail_unless(easy->set.happy_eyeballs_res_delay == 25,
              "default resolution delay must be 25ms");
  result = curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS, 100L);
  abort_unless(!result, "could not set resolution delay");
  fail_unless(easy->set.happy_eyeballs_res_delay == 100,
              "custom resolution delay was not stored");
  fail_unless(easy->set.happy_eyeballs_timeout == CURL_HET_DEFAULT,
              "resolution delay changed connection attempt spacing");
  result = curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS, 7L);
  abort_unless(!result, "could not set connection attempt spacing");
  fail_unless(easy->set.happy_eyeballs_res_delay == 100,
              "connection attempt spacing changed resolution delay");

  result = curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS, -1L);
  fail_unless(result == CURLE_BAD_FUNCTION_ARGUMENT,
              "negative resolution delay must be rejected");
  fail_unless(easy->set.happy_eyeballs_res_delay == 100,
              "invalid resolution delay changed the previous value");

  dup = curl_easy_duphandle(easy);
  abort_unless(dup, "could not duplicate handle");
  fail_unless(dup->set.happy_eyeballs_res_delay == 100,
              "duplicated handle lost its resolution delay");
  curl_easy_reset(easy);
  fail_unless(easy->set.happy_eyeballs_res_delay == 25,
              "reset did not restore the default resolution delay");
  fail_unless(dup->set.happy_eyeballs_res_delay == 100,
              "reset changed the duplicated handle");

  result = curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS, 0L);
  fail_unless(!result && !easy->set.happy_eyeballs_res_delay,
              "zero must disable the resolution wait");
  result = curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS,
                            LONG_MAX);
  fail_unless(!result && easy->set.happy_eyeballs_res_delay > 0,
              "large resolution delays must remain positive");

unit_test_abort:
  curl_easy_cleanup(dup);
  curl_easy_reset(easy);
}

#if defined(USE_CURL_ASYNC) && defined(USE_IPV6) && \
  !defined(CURL_DISABLE_HTTP)

#ifdef USE_HTTPSRR
/* Test-only flags outside the CURL_DNSQ_* bits */
#define T2608_CACHED_ADDR 0x80 /* queries: preload cached addresses */
#define T2608_ALIAS 0x40 /* positive: HTTPS answer is AliasMode */
#endif

struct t2608_step {
  int elapsed_ms;
  uint8_t responses;
  uint8_t positive;
  bool ready;
  int wait_ms; /* -1: no wakeup expected */
};

struct t2608_case {
  const char *name;
  long delay_ms;
  uint8_t queries;
  size_t nsteps;
  struct t2608_step steps[6];
};

/* Steps: elapsed_ms, responses, positive, ready, wait_ms */
static const struct t2608_case t2608_cases[] = {
  {
    "slow A, then positive AAAA within the delay",
    25L,
    CURL_DNSQ_ADDR, 4,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      { 105, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 20 },
      { 110, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, TRUE, -1 }
    }
  },
  {
    "delay expires without AAAA; polling must not restart it",
    25L,
    CURL_DNSQ_ADDR, 6,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      { 110, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 15 },
      { 124, CURL_DNSQ_A, CURL_DNSQ_A, FALSE,  1 },
      { 125, CURL_DNSQ_A, CURL_DNSQ_A, TRUE,  -1 },
      { 150, CURL_DNSQ_A, CURL_DNSQ_A, TRUE,  -1 }
    }
  },
  {
    "negative AAAA ends the delay immediately",
    25L,
    CURL_DNSQ_ADDR, 3,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      { 110, CURL_DNSQ_ADDR, CURL_DNSQ_A, TRUE, -1 }
    }
  },
  {
    "positive AAAA arrives first",
    25L,
    CURL_DNSQ_ADDR, 2,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, TRUE, -1 }
    }
  },
  {
    "neither query has answered",
    25L,
    CURL_DNSQ_ADDR, 4,
    {
      {    0, 0, 0, FALSE, -1 },
      {   25, 0, 0, FALSE, -1 },
      {  100, 0, 0, FALSE, -1 },
      { 1000, 0, 0, FALSE, -1 }
    }
  },
  {
    "negative A must not start the delay",
    25L,
    CURL_DNSQ_ADDR, 4,
    {
      {    0, 0, 0, FALSE, -1 },
      {  100, CURL_DNSQ_A, 0, FALSE, -1 },
      { 1000, CURL_DNSQ_A, 0, FALSE, -1 },
      { 1010, CURL_DNSQ_ADDR, CURL_DNSQ_AAAA, TRUE, -1 }
    }
  },
  {
    "IPv4 only needs an address but no delay",
    25L,
    CURL_DNSQ_A, 2,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, TRUE, -1 }
    }
  },
  {
    "IPv6 only waits for AAAA without a resolution delay",
    25L,
    CURL_DNSQ_AAAA, 3,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, 0, 0, FALSE, -1 },
      { 110, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, TRUE, -1 }
    }
  },
  {
    "negative AAAA arrives before A",
    25L,
    CURL_DNSQ_ADDR, 3,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_AAAA, 0, FALSE, -1 },
      { 110, CURL_DNSQ_ADDR, CURL_DNSQ_A, TRUE, -1 }
    }
  },
  {
    "100ms delay is measured from the first address",
    100L,
    CURL_DNSQ_ADDR, 6,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 100 },
      { 125, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 75 },
      { 199, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 1 },
      { 200, CURL_DNSQ_A, CURL_DNSQ_A, TRUE, -1 },
      { 225, CURL_DNSQ_A, CURL_DNSQ_A, TRUE, -1 }
    }
  },
  {
    "preferred addresses end a custom delay early",
    100L,
    CURL_DNSQ_ADDR, 3,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 100 },
      { 150, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, TRUE, -1 }
    }
  },
  {
    "5ms resolution delay",
    5L,
    CURL_DNSQ_ADDR, 4,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 5 },
      { 104, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 1 },
      { 105, CURL_DNSQ_A, CURL_DNSQ_A, TRUE, -1 }
    }
  },
  {
    "zero delay still requires a usable address",
    0L,
    CURL_DNSQ_ADDR, 4,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, 0, 0, FALSE, -1 },
      { 150, CURL_DNSQ_A, CURL_DNSQ_A, TRUE, -1 },
      { 160, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, TRUE, -1 }
    }
  }
#ifdef USE_HTTPSRR
  ,
  {
    "A then AAAA then HTTPS within one delay",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 4,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      { 110, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, FALSE, 15 },
      { 115, CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS,
             CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, TRUE, -1 }
    }
  },
  {
    "AAAA then HTTPS, without waiting for A",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 3,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, FALSE, 25 },
      { 110, CURL_DNSQ_AAAA | CURL_DNSQ_HTTPS,
             CURL_DNSQ_AAAA | CURL_DNSQ_HTTPS, TRUE, -1 }
    }
  },
  {
    "AAAA then missing HTTPS expires at first address plus 25ms",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 4,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, FALSE, 25 },
      { 124, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, FALSE, 1 },
      { 125, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, TRUE, -1 }
    }
  },
  {
    "HTTPS without addresses does not start the delay",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 4,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_HTTPS, CURL_DNSQ_HTTPS, FALSE, -1 },
      { 200, CURL_DNSQ_A | CURL_DNSQ_HTTPS,
             CURL_DNSQ_A | CURL_DNSQ_HTTPS, FALSE, 25 },
      { 210, CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS,
             CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, TRUE, -1 }
    }
  },
  {
    "HTTPS arrival must not restart the wait for AAAA",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 4,
    {
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      { 110, CURL_DNSQ_A | CURL_DNSQ_HTTPS,
             CURL_DNSQ_A | CURL_DNSQ_HTTPS, FALSE, 15 },
      { 124, CURL_DNSQ_A | CURL_DNSQ_HTTPS,
             CURL_DNSQ_A | CURL_DNSQ_HTTPS, FALSE, 1 },
      { 125, CURL_DNSQ_A | CURL_DNSQ_HTTPS,
             CURL_DNSQ_A | CURL_DNSQ_HTTPS, TRUE, -1 }
    }
  },
  {
    "AAAA arrival must not restart the wait for HTTPS",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 5,
    {
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      { 110, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, FALSE, 15 },
      { 124, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, FALSE, 1 },
      { 125, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, TRUE, -1 },
      { 130, CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS,
             CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, TRUE, -1 }
    }
  },
  {
    "IPv4 only still waits briefly for HTTPS",
    25L,
    CURL_DNSQ_A | CURL_DNSQ_HTTPS, 3,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      { 110, CURL_DNSQ_A | CURL_DNSQ_HTTPS,
             CURL_DNSQ_A | CURL_DNSQ_HTTPS, TRUE, -1 }
    }
  },
  {
    "negative HTTPS ends the delay",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 2,
    {
      { 100, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, FALSE, 25 },
      { 110, CURL_DNSQ_AAAA | CURL_DNSQ_HTTPS, CURL_DNSQ_AAAA, TRUE, -1 }
    }
  },
  {
    "AliasMode alone must not end the delay",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 3,
    {
      { 100, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, FALSE, 25 },
      { 110, CURL_DNSQ_AAAA | CURL_DNSQ_HTTPS,
             CURL_DNSQ_AAAA | T2608_ALIAS, FALSE, 15 },
      { 125, CURL_DNSQ_AAAA | CURL_DNSQ_HTTPS,
             CURL_DNSQ_AAAA | T2608_ALIAS, TRUE, -1 }
    }
  },
  {
    "AliasMode still waits after all addresses answered",
    25L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 4,
    {
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      { 110, CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS,
             CURL_DNSQ_ADDR | T2608_ALIAS, FALSE, 15 },
      { 124, CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS,
             CURL_DNSQ_ADDR | T2608_ALIAS, FALSE, 1 },
      { 125, CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS,
             CURL_DNSQ_ADDR | T2608_ALIAS, TRUE, -1 }
    }
  },
  {
    "cached addresses still wait for HTTPS",
    25L,
    CURL_DNSQ_A | CURL_DNSQ_HTTPS | T2608_CACHED_ADDR, 2,
    {
      {   0, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 25 },
      {  10, CURL_DNSQ_A | CURL_DNSQ_HTTPS,
             CURL_DNSQ_A | CURL_DNSQ_HTTPS, TRUE, -1 }
    }
  },
  {
    "custom delay shares one deadline for AAAA and HTTPS",
    100L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 5,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_A, CURL_DNSQ_A, FALSE, 100 },
      { 150, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, FALSE, 50 },
      { 199, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, FALSE, 1 },
      { 200, CURL_DNSQ_ADDR, CURL_DNSQ_ADDR, TRUE, -1 }
    }
  },
  {
    "zero delay proceeds with HTTPS still pending",
    0L,
    CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, 3,
    {
      {   0, 0, 0, FALSE, -1 },
      { 100, CURL_DNSQ_AAAA, CURL_DNSQ_AAAA, TRUE, -1 },
      { 110, CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS,
             CURL_DNSQ_ADDR | CURL_DNSQ_HTTPS, TRUE, -1 }
    }
  }
#endif
};

#ifdef USE_HTTPSRR
/* Complete a DNS filter with a cached answer, no requests are sent */
static CURLcode t2608_complete(struct Curl_easy *data,
                               struct Curl_cfilter *cf,
                               struct Curl_peer *peer,
                               uint8_t queries, uint8_t positive)
{
  struct Curl_dns_entry *dns;
  struct Curl_addrinfo *addr = NULL;
  struct Curl_https_rrinfo *hinfo = NULL;
  struct Curl_resolv_async *async;
  struct Curl_cfilter *next;
  CURLcode result;
  bool done;

  if(queries == CURL_DNSQ_HTTPS) {
    if(positive & (CURL_DNSQ_HTTPS | T2608_ALIAS)) {
      hinfo = curlx_calloc(1, sizeof(*hinfo));
      if(!hinfo)
        return CURLE_OUT_OF_MEMORY;
      hinfo->priority = (positive & T2608_ALIAS) ? 0 : 1;
    }
    dns = Curl_dnsc_mk_https(data, &hinfo, peer);
  }
  else {
    result = Curl_str2addr("192.0.2.1", peer->port, &addr);
    if(result)
      return result;
    dns = Curl_dnsc_mk_addr(data, queries, &addr, peer);
  }
  if(!dns)
    return CURLE_OUT_OF_MEMORY;
  result = Curl_dnscache_add(data, dns);
  Curl_dns_entry_unlink(data, &dns);
  if(result)
    return result;

  async = data->state.async;
  data->state.async = NULL;
  next = cf->next;
  cf->next = NULL;
  result = cf->cft->do_connect(cf, data, &done);
  cf->next = next;
  data->state.async = async;
  return result;
}
#endif

/* Drive the DNS filter with synthetic resolver results and timestamps */
static void t2608_run(struct Curl_easy *data, struct Curl_peer *peer,
                      const struct t2608_case *tc)
{
  struct Curl_cfilter *cf = NULL;
  struct Curl_cfchain chain;
#ifdef USE_HTTPSRR
  struct Curl_cfilter *https_cf = NULL;
#endif
  struct Curl_resolv_async async;
  struct Curl_addrinfo addr4, addr6;
  struct curltime now, deadline;
  CURLcode result;
  size_t i;
  char msg[192];

  memset(&chain, 0, sizeof(chain));
  memset(&async, 0, sizeof(async));
  memset(&addr4, 0, sizeof(addr4));
  memset(&addr6, 0, sizeof(addr6));
  addr4.ai_family = AF_INET;
  addr6.ai_family = AF_INET6;
  async.dns_queries = tc->queries & CURL_DNSQ_ADDR;
  async.start = curlx_now();
  /* The unstarted filter and the synthetic resolve both use id 0. */
  data->state.async = &async;

  result = curl_easy_setopt(data, CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS,
                            tc->delay_ms);
  abort_unless(!result, "could not set resolution delay");
  result = cf_dns_create(&cf, data, peer, async.dns_queries,
                         TRNSPRT_TCP, FALSE);
  abort_unless(!result, "could not create DNS filter");
  Curl_cfchain_add(&chain, cf);
#ifdef USE_HTTPSRR
  if(tc->queries & CURL_DNSQ_HTTPS) {
    result = cf_dns_create(&https_cf, data, peer, CURL_DNSQ_HTTPS,
                           TRNSPRT_TCP, FALSE);
    abort_unless(!result, "could not create HTTPS DNS filter");
    Curl_cfchain_add(&chain, https_cf);
    /* TLS may check a newly inserted filter before its first connect call. */
    fail_unless(!Curl_dns_cf_resolved_https(data, cf, peer),
                "an unstarted HTTPS filter must be pending");
  }
  if(tc->queries & T2608_CACHED_ADDR) {
    result = t2608_complete(data, cf, peer, async.dns_queries, CURL_DNSQ_A);
    abort_unless(!result, "could not load cached addresses");
    async.start = *Curl_pgrs_now(data);
  }
#endif

  for(i = 0; i < tc->nsteps; ++i) {
    const struct t2608_step *step = &tc->steps[i];
    bool ready;

    now = async.start;
    now.tv_sec += step->elapsed_ms / 1000;
    now.tv_usec += (step->elapsed_ms % 1000) * 1000;
    if(now.tv_usec >= 1000000) {
      ++now.tv_sec;
      now.tv_usec -= 1000000;
    }
    async.dns_responses = step->responses;
    async.ai_A = (step->positive & CURL_DNSQ_A) ? &addr4 : NULL;
    async.ai_AAAA = (step->positive & CURL_DNSQ_AAAA) ? &addr6 : NULL;
#ifdef USE_HTTPSRR
    if(https_cf && !https_cf->connected &&
       (step->responses & CURL_DNSQ_HTTPS)) {
      result = t2608_complete(data, https_cf, peer,
                              CURL_DNSQ_HTTPS, step->positive);
      abort_unless(!result, "could not complete HTTPS DNS filter");
    }
#endif

    /* Check that each blocked call schedules the remaining delay. */
    Curl_expire_clear_all(data);
    ready = cf_dns_ready_to_connect(cf, data, &now);
    curl_msnprintf(msg, sizeof(msg), "%s at %dms: unexpected readiness",
                   tc->name, step->elapsed_ms);
    fail_unless(ready == step->ready, msg);

    if(step->wait_ms >= 0) {
      deadline = now;
      deadline.tv_usec += step->wait_ms * 1000;
      if(deadline.tv_usec >= 1000000) {
        ++deadline.tv_sec;
        deadline.tv_usec -= 1000000;
      }
      curl_msnprintf(msg, sizeof(msg), "%s at %dms: missing wakeup",
                     tc->name, step->elapsed_ms);
      fail_unless(data->state.timeouts.first == EXPIRE_HAPPY_EYEBALLS, msg);
      curl_msnprintf(msg, sizeof(msg), "%s at %dms: wrong deadline",
                     tc->name, step->elapsed_ms);
      fail_unless(data->state.timeouts.offset_us[EXPIRE_HAPPY_EYEBALLS] ==
                  Curl_timeouts_offset_us(&data->multi->timeouts, &deadline),
                  msg);
    }
    else {
      curl_msnprintf(msg, sizeof(msg), "%s at %dms: unexpected wakeup",
                     tc->name, step->elapsed_ms);
      fail_unless(data->state.timeouts.first == EXPIRE_LAST, msg);
    }
  }

unit_test_abort:
  Curl_expire_clear_all(data);
  Curl_conn_cf_discard_chain(&chain.cf, data);
  Curl_dnscache_clear(data);
  data->state.async = NULL;
}

#endif

static void t2608_stop(CURL *easy, CURLM *multi, struct Curl_peer *peer)
{
  Curl_peer_unlink(&peer);
  if(multi && easy)
    curl_multi_remove_handle(multi, easy);
  curl_multi_cleanup(multi);
  curl_easy_cleanup(easy);
  curl_global_cleanup();
}

static CURLcode test_unit2608(const char *arg)
{
  CURL *easy = NULL;
  CURLM *multi = NULL;
  struct Curl_peer *peer = NULL;
  CURLcode result;
#if defined(USE_CURL_ASYNC) && defined(USE_IPV6) && \
  !defined(CURL_DISABLE_HTTP)
  size_t i;
#endif

  UNITTEST_BEGIN_SIMPLE

  global_init(CURL_GLOBAL_ALL);
  easy = curl_easy_init();
  abort_unless(easy, "curl_easy_init");
  t2608_options(easy);

#if defined(USE_CURL_ASYNC) && defined(USE_IPV6) && \
  !defined(CURL_DISABLE_HTTP)
  multi = curl_multi_init();
  abort_unless(multi, "curl_multi_init");
  abort_unless(curl_multi_add_handle(multi, easy) == CURLM_OK,
               "curl_multi_add_handle");
  Curl_pgrsStart(easy, NULL);
  Curl_pgrsTime(easy, TIMER_STARTSINGLE);
  result = Curl_peer_create(easy, &Curl_scheme_http, "dns.test", 80, &peer);
  abort_unless(!result, "could not create peer");

  for(i = 0; i < CURL_ARRAYSIZE(t2608_cases); ++i)
    t2608_run(easy, peer, &t2608_cases[i]);
#endif

  UNITTEST_END(t2608_stop(easy, multi, peer))
}
