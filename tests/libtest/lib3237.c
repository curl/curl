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
 * Transfers that wait for a connection because of the connection limits
 * of the multi handle. The test server plays several hosts: "one" to
 * "four".example.curl all resolve to it. A transfer set to `hold` pauses
 * when its response body arrives and keeps its connection busy that way,
 * for as long as the test wants.
 */

#define T3237_MAX_XFERS 16

struct t3237_xfer {
  CURL *curl;
  int limits; /* times refused a connection by the host limit */
  bool hold;  /* pause when response body data arrives */
  bool held;  /* paused now */
  bool keep;  /* stay in the multi handle when done */
  bool may_fail; /* an error is what this one is there for */
  bool added;
  bool done;
  CURLcode result;
};

struct t3237_ctx {
  CURLM *multi;
  CURLM *other; /* a second one that shares connections with the first */
  CURLSH *share;
  struct curl_slist *resolve;
  long http_version; /* for all transfers, when set */
  struct t3237_xfer xfers[T3237_MAX_XFERS];
  size_t nxfers;
};

static size_t t3237_write_cb(char *buf, size_t size, size_t nmemb,
                             void *userp)
{
  struct t3237_xfer *x = userp;
  (void)buf;
  if(x->hold) {
    x->held = TRUE;
    return CURL_WRITEFUNC_PAUSE;
  }
  return size * nmemb;
}

/* Set up a transfer for the test's resource on `host`. NULL on failure. */
static struct t3237_xfer *t3237_new(struct t3237_ctx *ctx, const char *host,
                                    bool hold)
{
  struct t3237_xfer *x;
  char url[256];

  if(ctx->nxfers >= T3237_MAX_XFERS)
    return NULL;
  x = &ctx->xfers[ctx->nxfers];
  x->curl = curl_easy_init();
  if(!x->curl)
    return NULL;
  ctx->nxfers++;
  x->hold = hold;
  curl_msnprintf(url, sizeof(url), "http://%s.example.curl:%s/%d",
                 host, libtest_arg3, testnum);
  if(curl_easy_setopt(x->curl, CURLOPT_URL, url) ||
     curl_easy_setopt(x->curl, CURLOPT_RESOLVE, ctx->resolve) ||
     curl_easy_setopt(x->curl, CURLOPT_WRITEFUNCTION, t3237_write_cb) ||
     curl_easy_setopt(x->curl, CURLOPT_WRITEDATA, x) ||
     curl_easy_setopt(x->curl, CURLOPT_PRIVATE, x) ||
     curl_easy_setopt(x->curl, CURLOPT_NOSIGNAL, 1L) ||
     curl_easy_setopt(x->curl, CURLOPT_VERBOSE, 1L) ||
     (ctx->http_version &&
      curl_easy_setopt(x->curl, CURLOPT_HTTP_VERSION, ctx->http_version)))
    return NULL;
  return x;
}

/* Start the transfer, if there is one. */
static struct t3237_xfer *t3237_start(struct t3237_ctx *ctx,
                                      struct t3237_xfer *x)
{
  if(!x || curl_multi_add_handle(ctx->multi, x->curl))
    return NULL;
  x->added = TRUE;
  return x;
}

static struct t3237_xfer *t3237_add(struct t3237_ctx *ctx, const char *host,
                                    bool hold)
{
  return t3237_start(ctx, t3237_new(ctx, host, hold));
}

static CURLcode t3237_remove(struct t3237_ctx *ctx, struct t3237_xfer *x)
{
  if(x->added) {
    if(curl_multi_remove_handle(ctx->multi, x->curl))
      return TEST_ERR_MULTI;
    x->added = FALSE;
  }
  return CURLE_OK;
}

/* Let a held transfer finish. */
static CURLcode t3237_release(struct t3237_xfer *x)
{
  x->hold = FALSE;
  return curl_easy_pause(x->curl, CURLPAUSE_CONT);
}

/* The transfer has sent off its request. */
static bool t3237_sent(struct t3237_xfer *x)
{
  long n = 0;
  return !curl_easy_getinfo(x->curl, CURLINFO_REQUEST_SIZE, &n) && (n > 0);
}

static curl_off_t t3237_conn_id(struct t3237_xfer *x)
{
  curl_off_t id = -1;
  return curl_easy_getinfo(x->curl, CURLINFO_CONN_ID, &id) ? -1 : id;
}

/* Read completions without driving the multi handle again. */
static CURLcode t3237_drain(struct t3237_ctx *ctx)
{
  int left;
  CURLMsg *msg;

  for(;;) {
    msg = curl_multi_info_read(ctx->multi, &left);
    if(!msg)
      break;
    if(msg->msg == CURLMSG_DONE) {
      struct t3237_xfer *x = NULL;
      if(curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &x) || !x)
        return TEST_ERR_MAJOR_BAD;
      x->done = TRUE;
      x->result = msg->data.result;
      if(!x->keep && t3237_remove(ctx, x))
        return TEST_ERR_MULTI;
      if(x->result && !x->may_fail)
        return x->result;
    }
  }
  return CURLE_OK;
}

/* Run the transfers until `*flag` is set, `sender` has sent its request or
 * at least `pending` transfers wait for a connection. Any of the three, give
 * NULL/NULL/-1 for the ones not asked for. */
static CURLcode t3237_run(struct t3237_ctx *ctx, const bool *flag,
                          struct t3237_xfer *sender, int pending)
{
  CURLcode result = CURLE_OK;

  for(;;) {
    curl_off_t npending = -1;
    int running, numfds;

    multi_perform(ctx->multi, &running);
    result = t3237_drain(ctx);
    if(result)
      return result;
    if(curl_multi_get_offt(ctx->multi, CURLMINFO_XFERS_PENDING, &npending))
      return TEST_ERR_MULTI;
    if((flag && *flag) || (sender && t3237_sent(sender)) ||
       (pending >= 0 && npending >= pending))
      break;
    multi_poll(ctx->multi, NULL, 0, 50, &numfds);
    abort_on_test_timeout();
  }
test_cleanup:
  return result;
}

static CURLcode t3237_until(struct t3237_ctx *ctx, const bool *flag)
{
  return t3237_run(ctx, flag, NULL, -1);
}

static CURLcode t3237_until_pending(struct t3237_ctx *ctx, int pending)
{
  return t3237_run(ctx, NULL, NULL, pending);
}

static CURLcode t3237_check_pending(struct t3237_ctx *ctx, int expected)
{
  curl_off_t n = -1;
  if(curl_multi_get_offt(ctx->multi, CURLMINFO_XFERS_PENDING, &n) ||
     (n != expected)) {
    curl_mfprintf(stderr, "expected %d pending, got %" CURL_FORMAT_CURL_OFF_T
                  "\n", expected, n);
    return TEST_ERR_FAILURE;
  }
  return CURLE_OK;
}

/* Nothing is left to do right away and `pending` transfers wait: the ones
 * woken in vain have come to rest. */
static CURLcode t3237_settled(struct t3237_ctx *ctx, int pending)
{
  long timeout = 0;
  int i, running;

  for(i = 0; (i < 4) && !timeout; i++) {
    if(curl_multi_perform(ctx->multi, &running) ||
       curl_multi_timeout(ctx->multi, &timeout))
      return TEST_ERR_MULTI;
  }
  return timeout ? t3237_check_pending(ctx, pending) : TEST_ERR_FAILURE;
}

/* Set the connection limits of the multi handle, 0 for none. */
static CURLcode t3237_limits(struct t3237_ctx *ctx, long max_host,
                             long max_total)
{
  if(curl_multi_setopt(ctx->multi, CURLMOPT_MAX_HOST_CONNECTIONS, max_host) ||
     curl_multi_setopt(ctx->multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, max_total))
    return TEST_ERR_MULTI;
  return CURLE_OK;
}

/* Add a transfer to `host` that holds on to its connection. */
static CURLcode t3237_add_held(struct t3237_ctx *ctx, const char *host,
                               struct t3237_xfer **px)
{
  *px = t3237_add(ctx, host, TRUE);
  return *px ? t3237_until(ctx, &(*px)->held) : TEST_ERR_EASY_INIT;
}

/* Add `count` transfers to `host` that all end up waiting for a
 * connection, the multi has `pending` of those then. The last one added
 * is returned. */
static CURLcode t3237_add_queued(struct t3237_ctx *ctx, const char *host,
                                 int count, int pending,
                                 struct t3237_xfer **px)
{
  for(; count; --count) {
    *px = t3237_add(ctx, host, FALSE);
    if(!*px)
      return TEST_ERR_EASY_INIT;
  }
  return t3237_until_pending(ctx, pending);
}

/* The awaited transfer has to be done and fine. */
static CURLcode t3237_until_ok(struct t3237_ctx *ctx, struct t3237_xfer *x)
{
  CURLcode result = t3237_until(ctx, &x->done);
  return result ? result : x->result;
}

/* Count host limit refusals, including retries within the same clock tick. */
static int t3237_debug(CURL *curl, curl_infotype type, char *buf, size_t len,
                       void *userp)
{
  struct t3237_xfer *x = userp;
  static const char msg[] = "No more connections allowed to host\n";
  const size_t n = sizeof(msg) - 1;
  (void)curl;
  if((type == CURLINFO_TEXT) && (len >= n) && !memcmp(buf + len - n, msg, n))
    x->limits++;
  return 0;
}

static CURLcode t3237_count_limits(struct t3237_xfer *x)
{
  if(curl_easy_setopt(x->curl, CURLOPT_DEBUGFUNCTION, t3237_debug) ||
     curl_easy_setopt(x->curl, CURLOPT_DEBUGDATA, x))
    return TEST_ERR_EASY_INIT;
  return CURLE_OK;
}

/* test 3237: one connection per host. "one" stays busy and has two
 * transfers queued up. The one queued for "two" has to run when the
 * connection to "two" becomes free. The ones queued for "one" have to run
 * when the application allows a second connection per host. */
static CURLcode t3237_host_limit(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *b1 = NULL, *b2 = NULL, *queued = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 0);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "two", &b1);
  if(!result)
    result = t3237_add_queued(ctx, "one", 2, 2, &queued);
  if(!result)
    result = t3237_add_queued(ctx, "two", 1, 3, &b2);
  if(!result)
    result = t3237_release(b1);
  if(!result)
    result = t3237_until_ok(ctx, b2);
  /* Raise the limit when all is quiet. */
  if(!result)
    result = t3237_settled(ctx, 2);
  if(!result)
    result = t3237_limits(ctx, 2, 0);
  if(!result)
    result = t3237_until_ok(ctx, queued);
  return result;
}

/* test 3238: one connection per host, three in total and those in use by
 * "one", "two" and "three". Eight transfers for "four" queue up for the
 * total and one for "three" behind them. The first for "four" gets the
 * connection of "two" and stays busy, which leaves the other seven with
 * the limit of their host in the way: the next in line finds that out, the
 * others are not made to retry. The one queued for "three" has to run when
 * the connection to "three" becomes free. */
static CURLcode t3237_host_and_total_limit(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *x1 = NULL, *b1 = NULL;
  struct t3237_xfer *c1 = NULL, *b2 = NULL, *queued = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 3);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "two", &x1);
  if(!result)
    result = t3237_add_held(ctx, "three", &b1);
  if(result)
    return result;
  c1 = t3237_add(ctx, "four", TRUE);
  if(!c1)
    return TEST_ERR_EASY_INIT;
  result = t3237_add_queued(ctx, "four", 7, 8, &queued);
  if(!result)
    result = t3237_count_limits(queued);
  if(!result)
    result = t3237_add_queued(ctx, "three", 1, 9, &b2);
  if(!result)
    result = t3237_release(x1);
  if(!result)
    result = t3237_until(ctx, &c1->held);
  if(!result)
    result = t3237_release(b1);
  if(!result)
    result = t3237_until_ok(ctx, b2);
  if(!result)
    result = t3237_settled(ctx, 7);
  if(!result && queued->limits)
    result = TEST_ERR_FAILURE;
  return result;
}

/* test 3239: one connection per host, two in total and those in use by
 * "one" and "two". Eight transfers for "three" queue up for the total and
 * one for "four" behind them. The first for "three" gets the connection of
 * "two" and stays busy. When "one" is done, the transfer for "four" is the
 * only one that can use the room in the total. */
static CURLcode t3237_total_limit(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *x1 = NULL, *c1 = NULL;
  struct t3237_xfer *z1 = NULL, *queued = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 2);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "two", &x1);
  if(result)
    return result;
  c1 = t3237_add(ctx, "three", TRUE);
  if(!c1)
    return TEST_ERR_EASY_INIT;
  result = t3237_add_queued(ctx, "three", 7, 8, &queued);
  if(!result)
    result = t3237_add_queued(ctx, "four", 1, 9, &z1);
  if(!result)
    result = t3237_release(x1);
  if(!result)
    result = t3237_until(ctx, &c1->held);
  if(!result)
    result = t3237_release(a1);
  if(!result)
    result = t3237_until_ok(ctx, z1);
  return result;
}

/* test 3241: one connection per host. A CONNECT_ONLY transfer has the one
 * to "one" and keeps it until taken out of the multi handle. "two" is busy
 * and has six transfers queued up, a transfer for "one" is queued behind
 * them. It has to run when the CONNECT_ONLY transfer is removed. */
static CURLcode t3237_connect_only(struct t3237_ctx *ctx)
{
  struct t3237_xfer *x1 = NULL, *co = NULL, *a2 = NULL, *queued = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 0);
  if(!result)
    result = t3237_add_held(ctx, "two", &x1);
  if(result)
    return result;
  co = t3237_new(ctx, "one", FALSE);
  if(!co || curl_easy_setopt(co->curl, CURLOPT_CONNECT_ONLY, 1L))
    return TEST_ERR_EASY_INIT;
  co->keep = TRUE;
  if(!t3237_start(ctx, co))
    return TEST_ERR_MULTI;
  result = t3237_until_ok(ctx, co);
  if(!result)
    result = t3237_add_queued(ctx, "two", 6, 6, &queued);
  if(!result)
    result = t3237_add_queued(ctx, "one", 1, 7, &a2);
  if(result)
    return result;
  result = t3237_remove(ctx, co);
  return result ? result : t3237_until_ok(ctx, a2);
}

/* In 3261, 3262, 3264 and 3265 a PIPEWAIT waiter competes with a total
 * waiter. Removing a transfer closes its connection, which also makes the
 * multi handle recheck the next pending transfer of them all. One that has
 * to keep waiting is queued ahead of the others to take that. */
static CURLcode t3237_mixed_pipewait(struct t3237_ctx *ctx,
                                     struct t3237_xfer *a1,
                                     struct t3237_xfer *b1)
{
  struct t3237_xfer *waiter, *decoy, *limited = NULL, *c1 = NULL;
  CURLcode result;

  ctx->http_version = (long)CURL_HTTP_VERSION_2_0;
  waiter = t3237_new(ctx, "one", FALSE);
  if(!waiter || curl_easy_setopt(waiter->curl, CURLOPT_PIPEWAIT, 1L))
    return TEST_ERR_EASY_INIT;
  if(testnum >= 3264) {
    /* Removing "one" ends its upgrade. "three" gets the slot first and
       keeps it. The one for "two" takes the generic recheck. */
    c1 = t3237_new(ctx, "three", FALSE);
    if(!c1 || curl_easy_setopt(c1->curl, CURLOPT_CONNECT_ONLY, 1L))
      return TEST_ERR_EASY_INIT;
    c1->keep = TRUE;
    if(!t3237_add(ctx, "two", FALSE) || !t3237_start(ctx, waiter) ||
       !t3237_start(ctx, c1))
      return TEST_ERR_MULTI;
    result = t3237_until_pending(ctx, 3);
    if(!result)
      result = t3237_remove(ctx, a1);
    if(!result)
      result = t3237_until_ok(ctx, c1);
    if(!result && (testnum == 3265)) {
      /* A transfer to "one" queues for the total and gives up. The
         PIPEWAIT one keeps its turn for when "three" goes away. */
      result = t3237_add_queued(ctx, "one", 1, 3, &limited);
      if(!result)
        result = t3237_remove(ctx, limited);
    }
    if(!result)
      result = t3237_remove(ctx, c1);
    /* Check before another perform can process a shutdown. */
    if(!result)
      result = t3237_check_pending(ctx, 1);
    return result ? result : t3237_run(ctx, NULL, waiter, -1);
  }

  /* The second PIPEWAIT transfer takes the generic recheck. */
  decoy = t3237_new(ctx, "one", FALSE);
  limited = t3237_new(ctx, "one", FALSE);
  if(!decoy || !limited ||
     curl_easy_setopt(decoy->curl, CURLOPT_PIPEWAIT, 1L))
    return TEST_ERR_EASY_INIT;
  if(!t3237_start(ctx, waiter) || !t3237_start(ctx, decoy) ||
     !t3237_start(ctx, limited))
    return TEST_ERR_MULTI;
  result = t3237_until_pending(ctx, 3);
  if(!result && (testnum == 3262)) {
    /* The last transfer to "one" waiting for the total goes away. */
    result = t3237_add_queued(ctx, "three", 1, 4, &c1);
    if(!result)
      result = t3237_remove(ctx, limited);
  }
  /* The first PIPEWAIT transfer gets the opening and must pass it on: to
     the other transfer to "one" (3261) or to "three" (3262). */
  if(!result)
    result = t3237_remove(ctx, b1);
  if(!result)
    result = t3237_run(ctx, NULL, c1 ? c1 : limited, -1);
  /* The upgrade is still undecided. No immediate work may persist. */
  if(!result)
    result = t3237_settled(ctx, 2);
  if(!result && (t3237_sent(waiter) || t3237_sent(decoy)))
    result = TEST_ERR_FAILURE;
  return result;
}

/* test 3242: two connections in total. The server never responds. The
 * transfer to "one" asked to upgrade to HTTP/2, four more to "one" wait
 * with CURLOPT_PIPEWAIT for what becomes of that. A transfer for "two" is
 * queued behind them for the total. It has to run when the transfer that
 * has the connection to "two" is removed. */
static CURLcode t3237_pipewait(struct t3237_ctx *ctx)
{
  struct t3237_xfer *d1 = NULL, *b1 = NULL, *b2 = NULL, *waiter = NULL;
  CURLcode result;
  int i;

  result = t3237_limits(ctx, (testnum >= 3264) ? 1 : 0, 2);
  if(result)
    return result;
  d1 = t3237_new(ctx, "one", FALSE);
  if(!d1 || curl_easy_setopt(d1->curl, CURLOPT_HTTP_VERSION,
                             (long)CURL_HTTP_VERSION_2_0))
    return TEST_ERR_EASY_INIT;
  if(!t3237_start(ctx, d1))
    return TEST_ERR_MULTI;
  result = t3237_run(ctx, NULL, d1, -1);
  if(result)
    return result;
  b1 = t3237_add(ctx, "two", FALSE);
  if(!b1)
    return TEST_ERR_EASY_INIT;
  result = t3237_run(ctx, NULL, b1, -1);
  if(result)
    return result;
  if(testnum != 3242)
    return t3237_mixed_pipewait(ctx, d1, b1);
  for(i = 0; i < 4; i++) {
    waiter = t3237_new(ctx, "one", FALSE);
    if(!waiter ||
       curl_easy_setopt(waiter->curl, CURLOPT_HTTP_VERSION,
                        (long)CURL_HTTP_VERSION_2_0) ||
       curl_easy_setopt(waiter->curl, CURLOPT_PIPEWAIT, 1L))
      return TEST_ERR_EASY_INIT;
    if(!t3237_start(ctx, waiter))
      return TEST_ERR_MULTI;
  }
  result = t3237_add_queued(ctx, "two", 1, 5, &b2);
  if(result)
    return result;
  t3237_remove(ctx, b1);
  return t3237_run(ctx, NULL, b2, -1);
}

/* test 3243: one connection per host. "two" stays busy and has six
 * transfers queued up. "one" is busy and has two queued, one added before
 * those for "two" and one after. The application removes the transfer that
 * has the connection to "one" and right after it the first one queued,
 * which that woke. The other one queued for "one" has to run. */
static CURLcode t3237_removed_when_woken(struct t3237_ctx *ctx)
{
  struct t3237_xfer *x1 = NULL, *a1 = NULL, *a2 = NULL;
  struct t3237_xfer *a3 = NULL, *queued = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 0);
  if(!result)
    result = t3237_add_held(ctx, "two", &x1);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_queued(ctx, "one", 1, 1, &a2);
  if(!result)
    result = t3237_add_queued(ctx, "two", 6, 7, &queued);
  if(!result)
    result = t3237_add_queued(ctx, "one", 1, 8, &a3);
  if(result)
    return result;
  t3237_remove(ctx, a1);
  t3237_remove(ctx, a2);
  return t3237_until_ok(ctx, a3);
}

/* Allow time for setup on slow machines. Wait out the timer without
 * driving the multi handle, even if the sleep gets interrupted. */
#define T3237_TIMEOUT_MS 2000L

static CURLcode t3237_wait_for_expiry(void)
{
  struct curltime start = curlx_now();
  timediff_t left = T3237_TIMEOUT_MS + 1;
  do {
    if(curlx_wait_ms(left))
      return TEST_ERR_SELECT;
    left = T3237_TIMEOUT_MS + 1 - curlx_timediff_ms(curlx_now(), start);
  } while(left > 0);
  return CURLE_OK;
}

/* test 3244: one connection per host. "one" stays busy and has six
 * transfers queued up. "two" is busy and has two queued, one added before
 * those for "one" and one after. The first has a connect timeout that runs
 * out while it waits. When "two" gets free it is woken and fails. The other
 * one queued for "two" has to run. */
static CURLcode t3237_timed_out_when_woken(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *b1 = NULL, *b2 = NULL;
  struct t3237_xfer *b3 = NULL, *queued = NULL;
  CURLcode result;
  int i;

  result = t3237_limits(ctx, 1, 0);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "two", &b1);
  if(result)
    return result;
  b2 = t3237_new(ctx, "two", FALSE);
  if(!b2 || curl_easy_setopt(b2->curl, CURLOPT_CONNECTTIMEOUT_MS,
                              T3237_TIMEOUT_MS))
    return TEST_ERR_EASY_INIT;
  if(!t3237_start(ctx, b2))
    return TEST_ERR_MULTI;
  /* queue all of them together before its connect timeout can expire */
  for(i = 0; i < 6; i++) {
    queued = t3237_add(ctx, "one", FALSE);
    if(!queued)
      return TEST_ERR_EASY_INIT;
  }
  result = t3237_add_queued(ctx, "two", 1, 8, &b3);
  if(result)
    return result;
  b2->may_fail = TRUE;
  result = t3237_wait_for_expiry();
  if(!result)
    result = t3237_release(b1);
  if(!result)
    result = t3237_until_ok(ctx, b3);
  if(!result && (!b2->done || (b2->result != CURLE_OPERATION_TIMEDOUT)))
    result = TEST_ERR_FAILURE;
  return result;
}

/* test 3245: one connection per host. "one" stays busy and has six
 * transfers queued up. The transfer that has the connection to "two" never
 * gets done and times out. The one queued for "two" has to run then. */
static CURLcode t3237_busy_times_out(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *b1 = NULL, *b2 = NULL, *queued = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 0);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_queued(ctx, "one", 6, 6, &queued);
  if(result)
    return result;
  b1 = t3237_new(ctx, "two", TRUE);
  if(!b1 || curl_easy_setopt(b1->curl, CURLOPT_TIMEOUT_MS, T3237_TIMEOUT_MS))
    return TEST_ERR_EASY_INIT;
  if(!t3237_start(ctx, b1))
    return TEST_ERR_MULTI;
  result = t3237_until(ctx, &b1->held);
  if(!result)
    result = t3237_add_queued(ctx, "two", 1, 7, &b2);
  if(result)
    return result;
  b1->may_fail = TRUE;
  result = t3237_until_ok(ctx, b2);
  if(!result && (!b1->done || (b1->result != CURLE_OPERATION_TIMEDOUT)))
    result = TEST_ERR_FAILURE;
  return result;
}

/* test 3246: one connection per host, two in total and those in use by
 * "one" and "two". Two transfers for "three" queue up for the total, then
 * one for "one" for its host, then three more for "three". "one" gets done
 * and the first for "three" takes over its connection and stays busy. The
 * transfer queued for "one" has no connection to wait for anymore. It has
 * to run when "two" gets done and leaves room for a new one. */
static CURLcode t3237_host_lost_conn(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *b1 = NULL, *c1 = NULL;
  struct t3237_xfer *a2 = NULL, *queued = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 2);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "two", &b1);
  if(result)
    return result;
  /* Exercise both releases with the completed handles still attached. */
  a1->keep = b1->keep = TRUE;
  c1 = t3237_add(ctx, "three", TRUE);
  if(!c1)
    return TEST_ERR_EASY_INIT;
  result = t3237_add_queued(ctx, "three", 1, 2, &queued);
  if(!result)
    result = t3237_add_queued(ctx, "one", 1, 3, &a2);
  if(!result)
    result = t3237_add_queued(ctx, "three", 3, 6, &queued);
  if(!result)
    result = t3237_release(a1);
  if(!result)
    result = t3237_until(ctx, &c1->held);
  if(!result)
    result = t3237_release(b1);
  if(!result)
    result = t3237_until_ok(ctx, a2);
  return result;
}

/* tests 3247 to 3249: one connection per host, two in total and those in
 * use by "one" and "two". Five transfers for "four" queue up for the total,
 * and two for "one" for its host. "one" gets done, the first for "four"
 * takes over its connection and stays busy, leaving the others for "four"
 * behind their host limit. The first transfer queued for "one" gives up:
 * the application removes it (3247) or its connect timeout runs out while
 * it waits, with curl_multi_perform() (3248) or curl_multi_socket_action()
 * (3249). The second transfer queued for "one" has to run when "two" gets
 * done and leaves room for a new connection. */
static CURLcode t3237_earlier_waiter_gives_up(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *b1 = NULL, *d1 = NULL;
  struct t3237_xfer *a2 = NULL, *a3 = NULL, *queued = NULL;
  CURLcode result;
  int i;

  result = t3237_limits(ctx, 1, 2);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "two", &b1);
  if(result)
    return result;
  a1->keep = b1->keep = TRUE;
  d1 = t3237_add(ctx, "four", TRUE);
  if(!d1)
    return TEST_ERR_EASY_INIT;
  for(i = 0; i < 4; i++) {
    queued = t3237_add(ctx, "four", FALSE);
    if(!queued)
      return TEST_ERR_EASY_INIT;
  }
  a2 = t3237_new(ctx, "one", FALSE);
  if(!a2)
    return TEST_ERR_EASY_INIT;
  if(testnum != 3247) {
    if(curl_easy_setopt(a2->curl, CURLOPT_CONNECTTIMEOUT_MS, T3237_TIMEOUT_MS))
      return TEST_ERR_EASY_INIT;
    a2->keep = TRUE;
  }
  if(!t3237_start(ctx, a2))
    return TEST_ERR_MULTI;
  result = t3237_add_queued(ctx, "one", 1, 7, &a3);
  if(!result)
    result = t3237_release(a1);
  if(!result)
    result = t3237_until(ctx, &d1->held);
  if(result)
    return result;
  if(testnum == 3247)
    result = t3237_remove(ctx, a2);
  else {
    a2->may_fail = TRUE;
    result = t3237_wait_for_expiry();
    if(result)
      return result;
    if(testnum == 3249) {
      int running;
      if(curl_multi_socket_action(ctx->multi, CURL_SOCKET_TIMEOUT, 0,
                                  &running))
        return TEST_ERR_MULTI;
      /* The timeout must already be in the message queue. */
      result = t3237_drain(ctx);
    }
    else
      result = t3237_until(ctx, &a2->done);
    if(!result && (!a2->done || (a2->result != CURLE_OPERATION_TIMEDOUT)))
      return TEST_ERR_FAILURE;
  }
  if(!result)
    result = t3237_until_pending(ctx, 5);
  if(!result)
    result = t3237_release(b1);
  if(!result)
    result = t3237_until_ok(ctx, a3);
  return result;
}

/* tests 3250 and 3251: HTTP/2, two connections in total and those in use
 * by "one" and "two" (3250) or both by "one" (3251). Just one transfer may
 * use a connection, so one more for "one" queues up for the total and one
 * for "three" behind it. The application then allows a connection to have
 * more. The second connection gets free: the transfer queued for "one" is
 * woken and multiplexes onto the first connection to "one". The transfer
 * for "three" has to run then, since the room in the total is still there. */
static CURLcode t3237_woken_multiplexes(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *b1 = NULL, *a2 = NULL, *c1 = NULL;
  CURLcode result;

  ctx->http_version = (long)CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE;
  result = t3237_limits(ctx, 0, 2);
  if(!result &&
     curl_multi_setopt(ctx->multi, CURLMOPT_MAX_CONCURRENT_STREAMS, 1L))
    result = TEST_ERR_MULTI;
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, (testnum == 3250) ? "two" : "one", &b1);
  if(!result)
    result = t3237_add_queued(ctx, "one", 1, 1, &a2);
  if(!result)
    result = t3237_add_queued(ctx, "three", 1, 2, &c1);
  if(result)
    return result;
  if((t3237_conn_id(a1) < 0) || (t3237_conn_id(b1) < 0) ||
     (t3237_conn_id(a1) == t3237_conn_id(b1)))
    return TEST_ERR_FAILURE;
  b1->keep = TRUE;
  /* Neither completion may be needed for the other to make progress. */
  a2->hold = c1->hold = TRUE;
  if(curl_multi_setopt(ctx->multi, CURLMOPT_MAX_CONCURRENT_STREAMS, 100L))
    return TEST_ERR_MULTI;
  result = t3237_release(b1);
  if(!result)
    result = t3237_until(ctx, &a2->held);
  if(!result && (t3237_conn_id(a2) != t3237_conn_id(a1)))
    return TEST_ERR_FAILURE;
  if(!result)
    result = t3237_until(ctx, &c1->held);
  if(!result)
    result = t3237_release(a2);
  if(!result)
    result = t3237_release(c1);
  if(!result)
    result = t3237_until_ok(ctx, a2);
  if(!result)
    result = t3237_until_ok(ctx, c1);
  return result;
}

/* test 3252: queue a CONNECT_ONLY transfer and a regular one behind a
 * busy connection. The CONNECT_ONLY transfer gets the only slot and
 * keeps it even when done. The regular transfer must not retry until
 * the application removes the CONNECT_ONLY handle. */
static CURLcode t3237_connect_only_done(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *co = NULL, *a2 = NULL;
  struct t3237_xfer *b1 = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 0);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "two", &b1);
  if(result)
    return result;
  co = t3237_new(ctx, "one", FALSE);
  a2 = t3237_new(ctx, "one", FALSE);
  if(!co || !a2 || curl_easy_setopt(co->curl, CURLOPT_CONNECT_ONLY, 1L) ||
     t3237_count_limits(a2))
    return TEST_ERR_EASY_INIT;
  a1->keep = co->keep = TRUE;
  /* Evicting the idle connection can also cause a generic retry.
   * Put a waiter for "two" first in line for that. */
  if(!t3237_start(ctx, co) || !t3237_add(ctx, "two", FALSE) ||
     !t3237_start(ctx, a2))
    return TEST_ERR_MULTI;
  result = t3237_until_pending(ctx, 3);
  if(result)
    return result;
  if(co->done || (a2->limits != 1))
    return TEST_ERR_FAILURE;
  result = t3237_release(a1);
  if(!result)
    result = t3237_until_ok(ctx, co);
  if(!result)
    result = t3237_until_pending(ctx, 2);
  if(result)
    return result;
  if(a2->limits != 1)
    return TEST_ERR_FAILURE;
  result = t3237_remove(ctx, co);
  return result ? result : t3237_until_ok(ctx, a2);
}

/* test 3253: one connection per host, two in total. "one" stays busy and
 * "two" has a transfer queued for its host while "three" waits for the
 * total. When "two" finishes, "three" takes its turn ahead of the next
 * transfer for "two", and "two" runs once "three" finishes. */
static CURLcode t3237_total_fairness(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *b1 = NULL, *b2 = NULL, *c1 = NULL;
  CURLcode result;

  result = t3237_limits(ctx, 1, 2);
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "two", &b1);
  if(!result)
    result = t3237_add_queued(ctx, "two", 1, 1, &b2);
  if(!result)
    result = t3237_add_queued(ctx, "three", 1, 2, &c1);
  if(!result)
    result = t3237_release(b1);
  if(!result)
    result = t3237_until_ok(ctx, c1);
  if(!result)
    result = t3237_until_ok(ctx, b2);
  return result;
}

/* Release one transfer with two others queued. Give each a chance to
 * retry, then drive once more to catch a repeated wake-up. */
static CURLcode t3237_freed(struct t3237_ctx *ctx, struct t3237_xfer *x,
                            int pending)
{
  int i;
  CURLcode result = t3237_release(x);
  if(!result)
    result = t3237_until_ok(ctx, x);
  for(i = 0; !result && i < 3; i++)
    result = t3237_run(ctx, NULL, NULL, 0);
  return result ? result : t3237_check_pending(ctx, pending);
}

/* Fill one HTTP/2 connection, the only one allowed. "two" waits for the
 * total: a free stream is nothing it could use. Tests 3254-3257 free one
 * stream with one or both waiters incompatible. Test 3263 frees two at
 * once. */
static CURLcode t3237_free_stream(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1 = NULL, *a2 = NULL, *first = NULL;
  struct t3237_xfer *second = NULL, *queued = NULL;
  bool neither = (testnum == 3257);
  CURLcode result;

  ctx->http_version = (long)CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE;
  result = t3237_limits(ctx, 1, 1);
  if(!result &&
     curl_multi_setopt(ctx->multi, CURLMOPT_MAX_CONCURRENT_STREAMS,
                       (testnum == 3263) ? 3L : 2L))
    result = TEST_ERR_MULTI;
  if(!result)
    result = t3237_add_held(ctx, "one", &a1);
  if(!result)
    result = t3237_add_held(ctx, "one", &a2);
  if(!result)
    result = t3237_add_queued(ctx, "two", 1, 1, &queued);
  if(result)
    return result;
  if((t3237_conn_id(a1) < 0) || (t3237_conn_id(a1) != t3237_conn_id(a2)))
    return TEST_ERR_FAILURE;
  if(testnum == 3263) {
    /* Keep one stream busy. Free two others without driving the multi,
       then cancel the first waiter before either can retry. */
    struct t3237_xfer *busy = NULL;
    result = t3237_add_held(ctx, "one", &busy);
    if(!result)
      result = t3237_add_queued(ctx, "one", 1, 2, &first);
    if(!result)
      result = t3237_add_queued(ctx, "one", 2, 4, &second);
    if(result)
      return result;
    if(t3237_remove(ctx, a1) || t3237_remove(ctx, a2) ||
       t3237_remove(ctx, first))
      return TEST_ERR_MULTI;
    /* The other two must both be awake before either reaches DID. */
    result = t3237_check_pending(ctx, 1);
    if(!result)
      result = t3237_until_ok(ctx, second);
    if(!result && (t3237_conn_id(second) != t3237_conn_id(busy)))
      result = TEST_ERR_FAILURE;
    return result;
  }
  a1->keep = (testnum == 3255);
  first = t3237_new(ctx, "one", FALSE);
  second = t3237_new(ctx, "one", TRUE);
  if(!first || !second)
    return TEST_ERR_EASY_INIT;
  if(testnum == 3256)
    result = curl_easy_setopt(first->curl, CURLOPT_HTTP_VERSION,
                              (long)CURL_HTTP_VERSION_1_1);
  else
    result = curl_easy_setopt(first->curl, CURLOPT_FRESH_CONNECT, 1L);
  if(!result && neither) {
    result = curl_easy_setopt(second->curl, CURLOPT_HTTP_VERSION,
                              (long)CURL_HTTP_VERSION_1_1);
    if(!result)
      result = t3237_count_limits(first);
    if(!result)
      result = t3237_count_limits(second);
  }
  if(result)
    return result;
  if(!t3237_start(ctx, first))
    return TEST_ERR_MULTI;
  result = t3237_until_pending(ctx, 2);
  if(!result && !t3237_start(ctx, second))
    return TEST_ERR_MULTI;
  if(!result)
    result = t3237_until_pending(ctx, 3);
  if(!result)
    result = t3237_freed(ctx, a1, neither ? 3 : 2);
  if(result)
    return result;
  if(neither)
    return ((first->limits == 2) && (second->limits == 2)) ?
      CURLE_OK : TEST_ERR_FAILURE;
  result = t3237_until(ctx, &second->held);
  if(!result)
    result = t3237_release(second);
  if(!result)
    result = t3237_until_ok(ctx, second);
  if(!result && (t3237_conn_id(second) != t3237_conn_id(a2)))
    result = TEST_ERR_FAILURE;
  return result;
}

/* tests 3258 to 3260: a and b use separate pools in the same multi.
 * Each has a single busy connection. Queue a's waiter first and release
 * b's connection. Only b's waiter can use the room. It stays busy for the
 * check: with nobody left to wait in b's pool, a's waiter gets a try like
 * any other when a transfer is done. */
static CURLcode t3237_two_pools(struct t3237_ctx *ctx)
{
  struct t3237_xfer *a1, *b1, *a2, *b2;
  bool host = (testnum == 3260);
  bool share_b = (testnum == 3259);
  CURLcode result = t3237_limits(ctx, host ? 1 : 0, host ? 0 : 1);

  if(result)
    return result;
  ctx->share = curl_share_init();
  if(!ctx->share || curl_share_setopt(ctx->share, CURLSHOPT_SHARE,
                                     CURL_LOCK_DATA_CONNECT))
    return TEST_ERR_FAILURE;
  a1 = t3237_new(ctx, "one", TRUE);
  b1 = t3237_new(ctx, host ? "one" : "two", TRUE);
  a2 = t3237_new(ctx, host ? "one" : "three", FALSE);
  b2 = t3237_new(ctx, host ? "one" : "four", TRUE);
  if(!a1 || !b1 || !a2 || !b2 ||
     curl_easy_setopt(share_b ? b1->curl : a1->curl, CURLOPT_SHARE,
                      ctx->share) ||
     curl_easy_setopt(share_b ? b2->curl : a2->curl, CURLOPT_SHARE,
                      ctx->share))
    return TEST_ERR_EASY_INIT;
  if(host && t3237_count_limits(a2))
    return TEST_ERR_EASY_INIT;
  if(!t3237_start(ctx, a1))
    return TEST_ERR_MULTI;
  result = t3237_until(ctx, &a1->held);
  if(!result && !t3237_start(ctx, b1))
    return TEST_ERR_MULTI;
  if(!result)
    result = t3237_until(ctx, &b1->held);
  if(!result && !t3237_start(ctx, a2))
    return TEST_ERR_MULTI;
  if(!result)
    result = t3237_until_pending(ctx, 1);
  if(!result && !t3237_start(ctx, b2))
    return TEST_ERR_MULTI;
  if(!result)
    result = t3237_until_pending(ctx, 2);
  if(!result)
    result = t3237_freed(ctx, b1, 1);
  if(!result)
    result = t3237_until(ctx, &b2->held);
  if(!result && host && (a2->limits != 1))
    result = TEST_ERR_FAILURE;
  if(!result)
    result = t3237_release(b2);
  if(!result)
    result = t3237_until_ok(ctx, b2);
  return result;
}

/* test 3266: two multi handles share a connection pool, with one
 * connection per host here. The other one has the connection to "one" and
 * a transfer to "one" here has to wait. Nothing tells it when the other
 * multi handle is done. It gets its try when a transfer to "two" finishes
 * here. */
static CURLcode t3237_other_multi(struct t3237_ctx *ctx)
{
  struct t3237_xfer *x1, *a1, *b1;
  CURLM *mine = ctx->multi;
  CURLcode result;

  ctx->share = curl_share_init();
  ctx->other = curl_multi_init();
  if(!ctx->share || !ctx->other ||
     curl_share_setopt(ctx->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT))
    return TEST_ERR_FAILURE;
  x1 = t3237_new(ctx, "one", TRUE);
  a1 = t3237_new(ctx, "one", FALSE);
  if(!x1 || !a1 ||
     curl_easy_setopt(x1->curl, CURLOPT_SHARE, ctx->share) ||
     curl_easy_setopt(a1->curl, CURLOPT_SHARE, ctx->share))
    return TEST_ERR_EASY_INIT;

  ctx->multi = ctx->other;
  result = t3237_start(ctx, x1) ? t3237_until(ctx, &x1->held) :
    TEST_ERR_MULTI;
  ctx->multi = mine;
  if(!result)
    result = t3237_limits(ctx, 1, 0);
  if(!result && !t3237_start(ctx, a1))
    result = TEST_ERR_MULTI;
  if(!result)
    result = t3237_until_pending(ctx, 1);
  if(!result)
    result = t3237_release(x1);
  if(result)
    return result;
  ctx->multi = ctx->other;
  result = t3237_until_ok(ctx, x1);
  ctx->multi = mine;
  if(result)
    return result;
  b1 = t3237_add(ctx, "two", FALSE);
  if(!b1)
    return TEST_ERR_EASY_INIT;
  result = t3237_until_ok(ctx, b1);
  return result ? result : t3237_until_ok(ctx, a1);
}

static CURLcode test_lib3237(const char *URL)
{
  static const char * const hosts[] = { "one", "two", "three", "four" };
  struct t3237_ctx ctx;
  CURLcode result = CURLE_OK;
  size_t i;

  (void)URL;
  memset(&ctx, 0, sizeof(ctx));
  start_test_timing();
  global_init(CURL_GLOBAL_ALL);

  for(i = 0; i < CURL_ARRAYSIZE(hosts); i++) {
    char entry[256];
    struct curl_slist *list;
    curl_msnprintf(entry, sizeof(entry), "%s.example.curl:%s:%s",
                   hosts[i], libtest_arg3, libtest_arg2);
    list = curl_slist_append(ctx.resolve, entry);
    if(!list) {
      result = TEST_ERR_MAJOR_BAD;
      goto test_cleanup;
    }
    ctx.resolve = list;
  }
  multi_init(ctx.multi);

  switch(testnum) {
  case 3237:
    result = t3237_host_limit(&ctx);
    break;
  case 3238:
    result = t3237_host_and_total_limit(&ctx);
    break;
  case 3239:
    result = t3237_total_limit(&ctx);
    break;
  case 3241:
    result = t3237_connect_only(&ctx);
    break;
  case 3242:
  case 3261:
  case 3262:
  case 3264:
  case 3265:
    result = t3237_pipewait(&ctx);
    break;
  case 3243:
    result = t3237_removed_when_woken(&ctx);
    break;
  case 3244:
    result = t3237_timed_out_when_woken(&ctx);
    break;
  case 3245:
    result = t3237_busy_times_out(&ctx);
    break;
  case 3246:
    result = t3237_host_lost_conn(&ctx);
    break;
  case 3247:
  case 3248:
  case 3249:
    result = t3237_earlier_waiter_gives_up(&ctx);
    break;
  case 3250:
  case 3251:
    result = t3237_woken_multiplexes(&ctx);
    break;
  case 3252:
    result = t3237_connect_only_done(&ctx);
    break;
  case 3253:
    result = t3237_total_fairness(&ctx);
    break;
  case 3254:
  case 3255:
  case 3256:
  case 3257:
  case 3263:
    result = t3237_free_stream(&ctx);
    break;
  case 3258:
  case 3259:
  case 3260:
    result = t3237_two_pools(&ctx);
    break;
  case 3266:
    result = t3237_other_multi(&ctx);
    break;
  default:
    result = TEST_ERR_USAGE;
    break;
  }

test_cleanup:
  for(i = 0; i < ctx.nxfers; i++) {
    t3237_remove(&ctx, &ctx.xfers[i]);
    curl_easy_cleanup(ctx.xfers[i].curl);
  }
  curl_multi_cleanup(ctx.multi);
  curl_multi_cleanup(ctx.other);
  curl_share_cleanup(ctx.share);
  curl_slist_free_all(ctx.resolve);
  curl_global_cleanup();
  return result;
}
