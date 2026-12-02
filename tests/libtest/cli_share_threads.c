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
/*
 * Transfers in several threads that use the connection pool of one share.
 * Some threads drive a multi handle each, the others call
 * curl_easy_perform(). No easy or multi handle is used by more than one
 * thread. Made to run with ThreadSanitizer.
 */
#include "first.h"

#include "curl_threads.h"

#ifdef USE_THREADS

#define ST_MAX_THREADS 64

enum st_kind {
  ST_MULTI,  /* drives a multi handle */
  ST_EASY,   /* calls curl_easy_perform() */
  ST_UPKEEP  /* calls curl_easy_upkeep() while the others run */
};

struct st_config {
  const char *url;
  CURLSH *share;
  long http_version;
  const char *cafile;
  struct curl_slist *host;
  size_t count;         /* transfers per thread */
  size_t max_parallel;  /* transfers per multi handle */
  curl_mutex_t locks[CURL_LOCK_DATA_LAST];
  curl_mutex_t stop_lock;
  bool connect_only;    /* some transfers of a multi handle only connect */
  bool stop;            /* tells the upkeep thread to end */
};

struct st_thread {
  struct st_config *cfg;
  enum st_kind kind;
  size_t idx;
  size_t ok;
  size_t failed;
  size_t upkeeps;
  size_t connect_only;
  long connects;
  curl_thread_t hnd;
};

static size_t st_write_cb(char *buf, size_t nitems, size_t buflen,
                          void *userdata)
{
  (void)buf;
  (void)userdata;
  return nitems * buflen;
}

/* `n` is the number of the transfer in its thread */
static void st_setup(CURL *curl, struct st_config *cfg, size_t n,
                     bool on_multi)
{
  curl_easy_setopt(curl, CURLOPT_URL, cfg->url);
  curl_easy_setopt(curl, CURLOPT_SHARE, cfg->share);
  curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, cfg->http_version);
  if(cfg->cafile)
    curl_easy_setopt(curl, CURLOPT_CAINFO, cfg->cafile);
  if(cfg->host)
    curl_easy_setopt(curl, CURLOPT_RESOLVE, cfg->host);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, st_write_cb);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
  /* some transfers treat the connection pool differently */
  if((n % 7) == 3)
    curl_easy_setopt(curl, CURLOPT_FORBID_REUSE, 1L);
  else if((n % 11) == 5)
    curl_easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
  if(cfg->connect_only && on_multi && ((n % 5) == 2)) {
    /* Only connect. The connection is closed when the easy handle gets
       removed from its multi handle. Marked for st_check(). */
    curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 1L);
    curl_easy_setopt(curl, CURLOPT_PRIVATE, cfg);
  }
}

static void st_check(struct st_thread *t, CURL *curl, CURLcode result)
{
  long code = 0;
  long connects = 0;
  char *connect_only = NULL;

  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  curl_easy_getinfo(curl, CURLINFO_NUM_CONNECTS, &connects);
  curl_easy_getinfo(curl, CURLINFO_PRIVATE, &connect_only);
  t->connects += connects;
  if(connect_only)
    t->connect_only++;
  if(result || (!connect_only && (code != 200))) {
    curl_mfprintf(stderr, "[t-%zu] transfer failed: %d (%s), response %ld\n",
                  t->idx, (int)result, curl_easy_strerror(result), code);
    t->failed++;
  }
  else
    t->ok++;
}

static void st_run_multi(struct st_thread *t)
{
  struct st_config *cfg = t->cfg;
  CURLM *multi = curl_multi_init();
  CURL **handles;
  size_t started = 0;
  size_t done = 0;
  size_t active = 0;
  size_t i;

  if(!multi) {
    t->failed = cfg->count;
    return;
  }

  while(done < cfg->count) {
    struct CURLMsg *m;
    int running = 0;
    int left = 0;

    /* Start the next transfers when the previous ones are done. In between,
       the connections of this multi handle are idle and the transfers of
       the other threads may take them. */
    while(!active && (started < cfg->count)) {
      size_t n = CURLMIN(cfg->max_parallel, cfg->count - started);
      for(i = 0; i < n; i++, started++) {
        CURL *curl = curl_easy_init();
        if(curl) {
          st_setup(curl, cfg, started, TRUE);
          if(!curl_multi_add_handle(multi, curl)) {
            active++;
            continue;
          }
          curl_easy_cleanup(curl);
        }
        curl_mfprintf(stderr, "[t-%zu] failed to add a transfer\n", t->idx);
        t->failed++;
        done++;
      }
    }

    if(curl_multi_perform(multi, &running)) {
      curl_mfprintf(stderr, "[t-%zu] curl_multi_perform() failed\n", t->idx);
      t->failed += cfg->count - done;
      break;
    }

    m = curl_multi_info_read(multi, &left);
    while(m) {
      if(m->msg == CURLMSG_DONE) {
        CURL *curl = m->easy_handle;
        st_check(t, curl, m->data.result);
        curl_multi_remove_handle(multi, curl);
        curl_easy_cleanup(curl);
        active--;
        done++;
      }
      m = curl_multi_info_read(multi, &left);
    }

    if(active)
      curl_multi_poll(multi, NULL, 0, 100, NULL);
  }

  handles = curl_multi_get_handles(multi);
  for(i = 0; handles && handles[i]; i++) {
    curl_multi_remove_handle(multi, handles[i]);
    curl_easy_cleanup(handles[i]);
  }
  curl_free(handles);
  curl_multi_cleanup(multi);
}

static void st_run_easy(struct st_thread *t)
{
  struct st_config *cfg = t->cfg;
  CURL *curl = NULL;
  size_t n;

  for(n = 0; n < cfg->count; n++) {
    if(!(n % 5)) {
      /* a new easy handle from time to time */
      curl_easy_cleanup(curl);
      curl = curl_easy_init();
    }
    else
      curl_easy_reset(curl);
    if(!curl) {
      t->failed++;
      continue;
    }
    st_setup(curl, cfg, n, FALSE);
    st_check(t, curl, curl_easy_perform(curl));
  }
  curl_easy_cleanup(curl);
}

static bool st_stopped(struct st_config *cfg)
{
  bool stop;
  Curl_mutex_acquire(&cfg->stop_lock);
  stop = cfg->stop;
  Curl_mutex_release(&cfg->stop_lock);
  return stop;
}

static void st_run_upkeep(struct st_thread *t)
{
  struct st_config *cfg = t->cfg;
  CURL *curl = curl_easy_init();

  if(!curl) {
    t->failed++;
    return;
  }
  /* a transfer first: upkeep uses the multi handle of the easy handle */
  st_setup(curl, cfg, 0, FALSE);
  st_check(t, curl, curl_easy_perform(curl));
  curl_easy_setopt(curl, CURLOPT_UPKEEP_INTERVAL_MS, 1L);
  while(!st_stopped(cfg)) {
    if(curl_easy_upkeep(curl)) {
      curl_mfprintf(stderr, "[t-%zu] curl_easy_upkeep() failed\n", t->idx);
      t->failed++;
    }
    t->upkeeps++;
    curlx_wait_ms(2);
  }
  curl_easy_cleanup(curl);
}

static CURL_THREAD_RETURN_T CURL_STDCALL st_thread_func(void *ptr)
{
  struct st_thread *t = ptr;

  switch(t->kind) {
  case ST_MULTI:
    st_run_multi(t);
    break;
  case ST_EASY:
    st_run_easy(t);
    break;
  case ST_UPKEEP:
    st_run_upkeep(t);
    break;
  }
  return 0;
}

static void st_lock_cb(CURL *curl, curl_lock_data data,
                       curl_lock_access laccess, void *userdata)
{
  struct st_config *cfg = userdata;
  (void)curl;
  (void)laccess;
  Curl_mutex_acquire(&cfg->locks[data]);
}

static void st_unlock_cb(CURL *curl, curl_lock_data data, void *userdata)
{
  struct st_config *cfg = userdata;
  (void)curl;
  Curl_mutex_release(&cfg->locks[data]);
}

static void st_execute(struct st_config *cfg, struct st_thread *threads,
                       size_t nthreads)
{
  size_t i;

  for(i = 0; i < CURL_ARRAYSIZE(cfg->locks); i++)
    Curl_mutex_init(&cfg->locks[i]);
  Curl_mutex_init(&cfg->stop_lock);
  curl_share_setopt(cfg->share, CURLSHOPT_LOCKFUNC, st_lock_cb);
  curl_share_setopt(cfg->share, CURLSHOPT_UNLOCKFUNC, st_unlock_cb);
  curl_share_setopt(cfg->share, CURLSHOPT_USERDATA, cfg);

  for(i = 0; i < nthreads; i++) {
    threads[i].hnd = Curl_thread_create(st_thread_func, &threads[i]);
    if(!threads[i].hnd) {
      curl_mfprintf(stderr, "[t-%zu] failed to create the thread\n", i);
      threads[i].failed++;
    }
  }
  /* the upkeep threads run as long as the transfers do */
  for(i = 0; i < nthreads; i++) {
    if(threads[i].hnd && (threads[i].kind != ST_UPKEEP)) {
      Curl_thread_join(&threads[i].hnd);
      Curl_thread_destroy(&threads[i].hnd);
    }
  }
  Curl_mutex_acquire(&cfg->stop_lock);
  cfg->stop = TRUE;
  Curl_mutex_release(&cfg->stop_lock);
  for(i = 0; i < nthreads; i++) {
    if(threads[i].hnd && (threads[i].kind == ST_UPKEEP)) {
      Curl_thread_join(&threads[i].hnd);
      Curl_thread_destroy(&threads[i].hnd);
    }
  }

  curl_share_setopt(cfg->share, CURLSHOPT_LOCKFUNC, NULL);
  curl_share_setopt(cfg->share, CURLSHOPT_UNLOCKFUNC, NULL);
  Curl_mutex_destroy(&cfg->stop_lock);
  for(i = 0; i < CURL_ARRAYSIZE(cfg->locks); i++)
    Curl_mutex_destroy(&cfg->locks[i]);
}

static void usage_share_threads(const char *msg)
{
  if(msg)
    curl_mfprintf(stderr, "%s\n", msg);
  curl_mfprintf(stderr,
    "usage: [options] url\n"
    "  download a URL in several threads that share a connection pool\n"
    "  -c         every fifth transfer of a multi handle only connects\n"
    "  -e number  threads that use curl_easy_perform() (default 2)\n"
    "  -m number  max parallel transfers of a multi handle (default 4)\n"
    "  -n number  transfers per thread (default 20)\n");
  curl_mfprintf(stderr,
    "  -t number  threads that drive a multi handle (default 4)\n"
    "  -u         run a thread that calls curl_easy_upkeep()\n"
    "  -C file    CA certificates\n"
    "  -r <host>:<port>:<addr>  resolve information\n"
    "  -V http_version (http/1.1, h2, h3) http version to use\n"
  );
}

static CURLcode test_cli_share_threads(const char *URL)
{
  struct st_config cfg;
  struct st_thread threads[ST_MAX_THREADS];
  size_t nmulti = 4;
  size_t neasy = 2;
  size_t nupkeep = 0;
  size_t nthreads;
  size_t i;
  size_t ok = 0;
  size_t failed = 0;
  size_t upkeeps = 0;
  size_t connect_only = 0;
  long connects = 0;
  char *resolve = NULL;
  char *cafile = NULL;
  int ch;
  CURLcode result = CURLE_OK;

  (void)URL;

  memset(&cfg, 0, sizeof(cfg));
  memset(threads, 0, sizeof(threads));
  cfg.http_version = CURL_HTTP_VERSION_2_0;
  cfg.count = 20;
  cfg.max_parallel = 4;

  while((ch = cgetopt(test_argc, test_argv, "ce:hm:n:t:uC:r:V:")) != -1) {
    const char *opt = coptarg;
    curl_off_t num;
    switch(ch) {
    case 'h':
      usage_share_threads(NULL);
      result = (CURLcode)2;
      goto optcleanup;
    case 'c':
      cfg.connect_only = TRUE;
      break;
    case 'e':
      if(!curlx_str_number(&opt, &num, ST_MAX_THREADS))
        neasy = (size_t)num;
      break;
    case 'm':
      if(!curlx_str_number(&opt, &num, LONG_MAX))
        cfg.max_parallel = (size_t)num;
      break;
    case 'n':
      if(!curlx_str_number(&opt, &num, LONG_MAX))
        cfg.count = (size_t)num;
      break;
    case 't':
      if(!curlx_str_number(&opt, &num, ST_MAX_THREADS))
        nmulti = (size_t)num;
      break;
    case 'u':
      nupkeep = 1;
      break;
    case 'C':
      curlx_free(cafile);
      cafile = curlx_strdup(coptarg);
      break;
    case 'r':
      curlx_free(resolve);
      resolve = curlx_strdup(coptarg);
      break;
    case 'V':
      if(!strcmp("http/1.1", coptarg))
        cfg.http_version = CURL_HTTP_VERSION_1_1;
      else if(!strcmp("h2", coptarg))
        cfg.http_version = CURL_HTTP_VERSION_2_0;
      else if(!strcmp("h3", coptarg))
        cfg.http_version = CURL_HTTP_VERSION_3ONLY;
      else {
        usage_share_threads("invalid http version");
        result = (CURLcode)1;
        goto optcleanup;
      }
      break;
    default:
      usage_share_threads("invalid option");
      result = (CURLcode)1;
      goto optcleanup;
    }
  }
  test_argc -= coptind;
  test_argv += coptind;

  nthreads = nmulti + neasy + nupkeep;
  if((test_argc != 1) || !nthreads || (nthreads > ST_MAX_THREADS) ||
     !cfg.max_parallel) {
    usage_share_threads("bad arguments");
    result = (CURLcode)2;
    goto optcleanup;
  }
  cfg.url = test_argv[0];
  cfg.cafile = cafile;

  if(curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) {
    curl_mfprintf(stderr, "curl_global_init() failed\n");
    result = (CURLcode)3;
    goto optcleanup;
  }

  if(resolve)
    cfg.host = curl_slist_append(NULL, resolve);

  cfg.share = curl_share_init();
  if(!cfg.share) {
    curl_mfprintf(stderr, "error allocating share\n");
    result = (CURLcode)1;
    goto cleanup;
  }
  curl_share_setopt(cfg.share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
  curl_share_setopt(cfg.share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
  curl_share_setopt(cfg.share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);

  for(i = 0; i < nthreads; i++) {
    threads[i].cfg = &cfg;
    threads[i].idx = i;
    threads[i].kind = (i < nmulti) ? ST_MULTI :
      ((i < nmulti + neasy) ? ST_EASY : ST_UPKEEP);
  }

  st_execute(&cfg, threads, nthreads);

  for(i = 0; i < nthreads; i++) {
    ok += threads[i].ok;
    failed += threads[i].failed;
    upkeeps += threads[i].upkeeps;
    connect_only += threads[i].connect_only;
    connects += threads[i].connects;
  }
  curl_mprintf("transfers=%zu failed=%zu connects=%ld upkeeps=%zu "
               "connect_only=%zu\n",
               ok + failed, failed, connects, upkeeps, connect_only);
  if(failed)
    result = (CURLcode)1;

cleanup:

  curl_share_cleanup(cfg.share);
  curl_slist_free_all(cfg.host);
  curl_global_cleanup();

optcleanup:

  curlx_free(resolve);
  curlx_free(cafile);

  return result;
}

#else /* !USE_THREADS */

static CURLcode test_cli_share_threads(const char *URL)
{
  (void)URL;
  /* test_25_share.py skips its cases on this */
  curl_mprintf("no thread support\n");
  return CURLE_OK;
}

#endif /* USE_THREADS */
