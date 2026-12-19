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

#include "urldata.h"
#include "curl_trc.h"
#include "strerror.h"
#include "cfilters.h"
#include "connect.h"
#include "cf-https-connect.h"
#include "cf-setup.h"
#include "multiif.h"
#include "progress.h"
#include "conncache.h"
#include "multihandle.h"
#include "select.h"
#include "vdns/cf-dns.h"
#include "curlx/strparse.h"

static struct Curl_peer *cfchain_get_destination(struct Curl_cfchain *chain)
{
  struct connectdata *conn = chain->conn;
  return chain->primary ?
    (conn->via_peer ? conn->via_peer : conn->origin) :
    (conn->via_peer2 ? conn->via_peer2 : conn->origin2);
}

struct Curl_peer *Curl_cf_get_destination(struct Curl_cfilter *cf)
{
  return cfchain_get_destination(cf->chain);
}

static struct Curl_peer *cfchain_get_first_peer(struct Curl_cfchain *chain)
{
  struct connectdata *conn = chain->conn;
#ifndef CURL_DISABLE_PROXY
  if(conn->socks_proxy.peer)
    return conn->socks_proxy.peer;
  if(conn->http_proxy.peer)
    return conn->http_proxy.peer;
#endif
  return !chain->primary ?
    (conn->via_peer2 ? conn->via_peer2 : conn->origin2) :
    (conn->via_peer ? conn->via_peer : conn->origin);
}

struct Curl_peer *Curl_cf_get_first_peer(struct Curl_cfilter *cf)
{
  return cfchain_get_first_peer(cf->chain);
}

struct Curl_peer *Curl_cfchain_get_via_peer(struct Curl_cfchain *chain)
{
  struct connectdata *conn = chain->conn;
  return chain->primary ? conn->via_peer : conn->via_peer2;
}

#if !defined(CURL_DISABLE_ALTSVC) || defined(USE_HTTPSRR)

enum alpnid Curl_alpn2alpnid(const unsigned char *name, size_t len)
{
  if(len == 2) {
    if(!memcmp(name, "h1", 2))
      return ALPN_h1;
    if(!memcmp(name, "h2", 2))
      return ALPN_h2;
    if(!memcmp(name, "h3", 2))
      return ALPN_h3;
  }
  else if(len == 8 && !memcmp(name, "http/1.1", 8))
    return ALPN_h1;
  return ALPN_none; /* unknown, probably rubbish input */
}

#endif

/* Milliseconds left of the connect timeout. */
static timediff_t connect_left_ms(struct Curl_easy *data,
                                  const struct curltime *pnow)
{
  timediff_t timeout_ms = (data->set.connecttimeout > 0) ?
    data->set.connecttimeout : DEFAULT_CONNECT_TIMEOUT;
  timediff_t elapsed_ms =
    curlx_ptimediff_ms(pnow, &data->conn->created) -
    data->conn->connect_start_ms;
  timediff_t left_ms = timeout_ms - elapsed_ms;
  DEBUGASSERT(data->conn->connect_start_ms >= 0);
  return left_ms ? left_ms : -1; /* 0 is "no limit", fake 1 ms expiry */
}

/* Common code for timeleft_now_ms() and Curl_timeleft_total_now_ms():
   `with_connect` controls whether the connect timeout is considered. */
static timediff_t timeleft_now_ms_int(struct Curl_easy *data,
                                      const struct curltime *pnow,
                                      bool with_connect)
{
  struct Curl_cfchain *chain = data->conn ?
                               &data->conn->chain : NULL;
  timediff_t timeleft_ms = 0;
  timediff_t ctimeleft_ms = 0;

  if(chain && CURL_CFCHAIN_IN_SHUTDOWN(chain))
    return Curl_cshutdn_timeleft_ms(data, chain);
  else if(with_connect && Curl_is_connecting(data)) {
    /* transfer has not reached DO phase yet */
    timediff_t ctimeout_ms = (data->set.connecttimeout > 0) ?
      data->set.connecttimeout : DEFAULT_CONNECT_TIMEOUT;
    ctimeleft_ms = ctimeout_ms -
      Curl_pgrs_since_ms(data, pnow, TIMER_STARTSINGLE);
    if(!ctimeleft_ms)
      ctimeleft_ms = -1; /* 0 is "no limit", fake 1 ms expiry */
  }
  else if(with_connect && data->conn && data->conn->connect_start_ms >= 0) {
    /* ongoing connect of filters, pbly FTP second socket */
    ctimeleft_ms = connect_left_ms(data, pnow);
  }
  else if(!data->set.timeout ||
          (data->set.connect_only && !Curl_is_connecting(data))) {
    /* no timeout in place, or a CONNECT_ONLY transfer that is done
       connecting: return "no limit" */
    return 0;
  }

  if(data->set.timeout) {
    timeleft_ms = data->set.timeout -
                  Curl_pgrs_since_ms(data, pnow, TIMER_STARTOP);
    if(!timeleft_ms)
      timeleft_ms = -1; /* 0 is "no limit", fake 1 ms expiry */
  }

  if(!ctimeleft_ms)
    return timeleft_ms;
  else if(!timeleft_ms)
    return ctimeleft_ms;
  return CURLMIN(ctimeleft_ms, timeleft_ms);
}

/*
 * timeleft_now_ms() returns the amount of milliseconds left allowed for the
 * transfer/connection. If the value is 0, there is no timeout (ie there is
 * infinite time left). If the value is negative, the timeout time has already
 * elapsed.
 *
 * @unittest 1303
 */
UNITTEST timediff_t timeleft_now_ms(struct Curl_easy *data,
                                    const struct curltime *pnow);
UNITTEST timediff_t timeleft_now_ms(struct Curl_easy *data,
                                    const struct curltime *pnow)
{
  return timeleft_now_ms_int(data, pnow, TRUE);
}

timediff_t Curl_timeleft_ms(struct Curl_easy *data)
{
  return timeleft_now_ms(data, Curl_pgrs_now(data));
}

/* Like Curl_timeleft_now_ms() but without the connect timeout: only the
   overall timeout is considered.
   @unittest 1303 */
timediff_t Curl_timeleft_total_now_ms(struct Curl_easy *data,
                                      const struct curltime *pnow)
{
  return timeleft_now_ms_int(data, pnow, FALSE);
}

timediff_t Curl_timeleft_now_ms(struct Curl_easy *data,
                                const struct curltime *pnow)
{
  return timeleft_now_ms(data, pnow);
}

/*
 * Used to extract socket and connectdata struct for the most recent
 * transfer on the given Curl_easy.
 *
 * The returned socket will be CURL_SOCKET_BAD in case of failure!
 */
curl_socket_t Curl_getconnectinfo(struct Curl_easy *data,
                                  struct connectdata **connp)
{
  /* this works for an easy handle:
   * - that has been used for curl_easy_perform()
   * - that is associated with a multi handle, and whose connection
   *   was detached with CURLOPT_CONNECT_ONLY
   */
  struct connectdata *conn = Curl_cpool_get_last_conn(data);
  if(connp)
    *connp = conn;
  return conn ? conn->chain.sock : CURL_SOCKET_BAD;
}

void Curl_conncontrol(struct connectdata *conn, int ctrl)
{
  if(!conn) {
    DEBUGASSERT(0);
    return;
  }
  switch(ctrl) {
    case CONNCTRL_CONN_KEEP:
      conn->bits.close = FALSE;
      break;
    case CONNCTRL_CONN_CLOSE:
      conn->bits.close = TRUE;
      break;
    case CONNCTRL_STREAM_CLOSE:
      /* stream close when multiplexing does not affect connection */
      if(!Curl_conn_is_multiplex(conn))
        conn->bits.close = TRUE;
      break;
    default:
      DEBUGASSERT(0);
      break;
  }
}

CURLcode Curl_conn_setup(struct Curl_easy *data,
                         struct connectdata *conn,
                         struct Curl_cfchain *chain,
                         int ssl_mode)
{
  struct Curl_peer *first_peer = cfchain_get_first_peer(chain);
  CURLcode result = CURLE_OK;
  uint8_t dns_queries;

  DEBUGASSERT(data);
  DEBUGASSERT(conn->scheme);
  DEBUGASSERT(!chain->cf);

  if(!first_peer)
    return CURLE_FAILED_INIT;

#ifndef CURL_DISABLE_HTTP
  if(!chain->cf &&
     conn->scheme->protocol == CURLPROTO_HTTPS) {
    DEBUGASSERT(ssl_mode != CURL_CF_SSL_DISABLE);
    result = Curl_cf_https_setup(
      data, cfchain_get_destination(chain), chain);
    if(result)
      goto out;
  }
#endif /* !CURL_DISABLE_HTTP */

  /* Still no cfilter set, apply default. */
  if(!chain->cf) {
    result = Curl_cf_setup_add(chain, data, conn->transport_wanted, ssl_mode);
    if(result)
      goto out;
  }

  DEBUGASSERT(chain->cf);
  /* Whatever the filter chain will be in the end, it will need the
   * resolving of `first_peer`. Add that now so the resolve is started
   * right away. */
  dns_queries = Curl_resolv_dns_queries(data, conn->ip_version);
  result = Curl_dns_cf_add_addr_resolve(data, chain->cf,
                                        first_peer, dns_queries,
                                        conn->transport_wanted);
  if(result)
    goto out;

out:
  return result;
}

#ifdef CURLVERBOSE
static CURLcode conn_connect_trace(struct Curl_easy *data,
                                   struct Curl_cfilter *cf)
{
  if(Curl_trc_is_verbose(data)) {
    struct ip_quadruple ipquad;
    bool is_ipv6;
    CURLcode result;

    result = Curl_conn_cf_get_ip_info(cf, data, &is_ipv6, &ipquad);
    if(result)
      return result;

    infof(data, "Established %sconnection to %s (%s port %u) from %s port %u ",
          !CF_IS_PRIMARY(cf) ? "2nd " : "",
          CURL_CONN_HOST_DISPNAME(data->conn),
          ipquad.remote_ip, ipquad.remote_port,
          ipquad.local_ip, ipquad.local_port);
  }
  return CURLE_OK;
}
#endif

/**
 * Update connection statistics
 */
static void conn_report_stats(struct Curl_easy *data,
                              struct Curl_cfchain *chain)
{
  /* We only gather stats for the primary chain */
  if(chain->primary)
    Curl_cfchain_cntrl_report_stats(data, chain);
}

void Curl_cfchain_report_failed(struct Curl_easy *data,
                                struct Curl_cfchain *chain)
{
  if(!chain->primary)
    return;
  /* Only filters connected at IP level have info to update. Filters
   * still racing for a connection, like happy eyeballing, pass it on
   * to a connected one only. */
  (void)Curl_conn_cf_cntrl(chain->cf, data, TRUE,
                           CF_CTRL_CONN_INFO_UPDATE, 0, NULL);
  conn_report_stats(data, chain);
}

CURLcode Curl_cfchain_connect(struct Curl_easy *data,
                              struct Curl_cfchain *chain,
                              bool blocking,
                              bool *done)
{
#define CF_CONN_NUM_POLLS_ON_STACK 5
  struct pollfd a_few_on_stack[CF_CONN_NUM_POLLS_ON_STACK];
  struct easy_pollset ps;
  struct curl_pollfds cpfds;
  struct Curl_cfilter *cf;
  CURLcode result = CURLE_OK;

  DEBUGASSERT(data);
  DEBUGASSERT(data->conn);

  if(data->conn->scheme->flags & PROTOPT_NONETWORK) {
    *done = TRUE;
    return CURLE_OK;
  }

  cf = chain->cf;
  if(!cf) {
    *done = FALSE;
    return CURLE_FAILED_INIT;
  }

  *done = (bool)cf->connected;
  if(*done)
    return CURLE_OK;

  if(data->conn->connect_start_ms < 0) {
    data->conn->connect_start_ms =
      curlx_ptimediff_ms(Curl_pgrs_now(data), &data->conn->created);
  }

  Curl_pollset_init(&ps);
  Curl_pollfds_init(&cpfds, a_few_on_stack, CF_CONN_NUM_POLLS_ON_STACK);
  while(!*done) {
    if(Curl_cfchain_needs_flush(data, chain)) {
      DEBUGF(infof(data, "Curl_conn_connect(%s), flush",
             chain->primary ? "" : "2nd"));
      result = Curl_cfchain_flush(data, chain);
      if(result && (result != CURLE_AGAIN))
        goto out;
    }

    result = cf->cft->do_connect(cf, data, done);
    CURL_TRC_CF(data, cf, "Curl_conn_connect(block=%d) -> %d, done=%d",
                blocking, (int)result, *done);
    if(!result && *done) {
      /* A final sanity check on connection security */
      if((data->state.origin->scheme->flags & PROTOPT_SSL) &&
         chain->primary && !Curl_conn_is_ssl(data->conn)) {
        DEBUGASSERT(0);
        failf(data, "transfer requires SSL, but not connected via SSL");
        result = CURLE_FAILED_INIT;
        goto out;
      }
      /* Now that the complete filter chain is connected, let all filters
       * persist information at the connection. E.g. cf-socket sets the
       * socket and ip related information. */
      Curl_conn_cntrl_update_info(data, data->conn);
      conn_report_stats(data, chain);
      Curl_cpool_conn_was_used(data, data->conn, Curl_pgrs_now(data));
      VERBOSE(result = conn_connect_trace(data, cf));
      VERBOSE(Curl_cfchain_trc(data, NULL, chain, "connected"));
      Curl_cfchain_remove_setup_filters(data, chain);
      VERBOSE(Curl_cfchain_trc(data, NULL, chain, "reduced to"));
      data->conn->connect_start_ms = -1;
      goto out;
    }
    else if(result) {
      CURL_TRC_CF(data, cf, "Curl_conn_connect(), filter returned %d",
                  (int)result);
      VERBOSE(Curl_cfchain_trc(data, NULL, chain, "failed to connect"));
      Curl_cfchain_report_failed(data, chain);
      goto out;
    }

    if(!blocking)
      goto out;
    else {
      /* check allowed time left */
      const struct curltime *pnow = Curl_pgrs_now(data);
      timediff_t timeout_ms = Curl_timeleft_now_ms(data, pnow);
      curl_socket_t sockfd = cf->chain->sock;
      int rc;

      if(timeout_ms < 0) {
        /* no need to continue if time already is up */
        failf(data, "connect timeout");
        result = CURLE_OPERATION_TIMEDOUT;
        goto out;
      }

      CURL_TRC_CF(data, cf, "Curl_conn_connect(block=1), do poll");
      Curl_pollset_reset(&ps);
      Curl_pollfds_reset(&cpfds);
      /* In general, we want to send after connect, wait on that. */
      if(sockfd != CURL_SOCKET_BAD)
        result = Curl_pollset_set_out_only(data, &ps, sockfd);
      if(!result)
        result = Curl_conn_adjust_pollset(data, data->conn, &ps);
      if(result)
        goto out;
      result = Curl_pollfds_add_ps(&cpfds, &ps);
      if(result)
        goto out;

      rc = Curl_poll(cpfds.pfds, cpfds.n,
                     CURLMIN(timeout_ms ? timeout_ms : 1000,
                             (cpfds.n ? 1000 : 10)));
      CURL_TRC_CF(data, cf, "Curl_conn_connect(block=1), Curl_poll() -> %d",
                  rc);
      if(rc < 0) {
        result = CURLE_COULDNT_CONNECT;
        goto out;
      }
      /* continue iterating */
    }
  }

out:
  Curl_pollset_cleanup(&ps);
  Curl_pollfds_cleanup(&cpfds);
  return result;
}

CURLcode Curl_conn_connect(struct Curl_easy *data,
                           bool blocking,
                           bool *done)
{
  return Curl_cfchain_connect(data, &data->conn->chain,
                              blocking, done);
}

void Curl_conn_set_multiplex(struct Curl_easy *data,
                             struct Curl_cfchain *chain, uint8_t http_version)
{
  if(chain->primary) {
    chain->conn->httpversion_seen = http_version;
    if(!chain->conn->bits.multiplex) {
      chain->conn->bits.multiplex = TRUE;
      if(!chain->conn->bits.connect_only)
        Curl_multi_connchanged_dest(data, chain->conn->destination);
    }
  }
}

struct Curl_peer *Curl_conn_get_origin(struct connectdata *conn)
{
  return conn->origin;
}

struct Curl_peer *Curl_conn_get_destination(struct connectdata *conn)
{
  return conn->via_peer ? conn->via_peer : conn->origin;
}

struct Curl_peer *Curl_conn_get_first_peer(struct connectdata *conn)
{
#ifndef CURL_DISABLE_PROXY
  if(conn->socks_proxy.peer)
    return conn->socks_proxy.peer;
  if(conn->http_proxy.peer)
    return conn->http_proxy.peer;
#endif
  return conn->via_peer ? conn->via_peer : conn->origin;
}

struct Curl_peer *Curl_cf_get_origin(struct Curl_cfilter *cf)
{
  struct connectdata *conn = CF_CONN(cf);
  return CF_IS_PRIMARY(cf) ? conn->origin : conn->origin2;
}
