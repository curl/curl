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
#include "tool_setup.h"

#include "tool_cfgable.h"
#include "tool_cb_wrt.h"
#include "tool_libinfo.h"
#include "tool_msgs.h"
#include "tool_operate.h"
#include "tool_split.h"

#ifdef _WIN32
#define PARTMODE (_S_IREAD | _S_IWRITE)
/* the system removes the part file when it is closed, also on a crash */
#define PARTFLAGS (O_CREAT | O_EXCL | O_RDWR | CURL_O_BINARY | _O_TEMPORARY)
#else
#define PARTMODE (S_IRUSR | S_IWUSR)
#define PARTFLAGS (O_CREAT | O_EXCL | O_RDWR | CURL_O_BINARY)
#endif

/* Defaults. Times scale up with the round-trip time on slow paths. 'first'
   is how long the download runs before it is split ("N" in the original
   design), 'left' how long a transfer must still have to go ("M"). */
#define SPLIT_FIRST_MS  1000 /* run at least this long before splitting */
#define SPLIT_WINDOW_MS 1000 /* shortest speed measurement */
#define SPLIT_LEFT_MS   2000 /* split a transfer with at least this left */
#define SPLIT_WAIT_MS   2000 /* shortest wait for a new transfer's reply */
#define SPLIT_MIN_PART  (1024 * 1024) /* smallest new part, in bytes */
#define SPLIT_MAX       4    /* most transfers for one download */
#define SPLIT_COPYSIZE  (64 * 1024)
#ifdef DEBUGBUILD
#define SPLIT_DBG_MAX   8    /* offsets the debug knob takes */
#endif

struct split_cfg {
  timediff_t first_ms;
  timediff_t window_ms;
  timediff_t left_ms;
  timediff_t wait_ms;
  curl_off_t min_part;
  unsigned int max;
#ifdef DEBUGBUILD
  curl_off_t dbg_at[SPLIT_DBG_MAX]; /* split at these offsets, in order */
  unsigned int dbg_count;
  bool dbg_undo;                    /* give every new part back at once */
  int dbg_fail;                     /* fail every new part, see below */
#endif
};

struct split_group {
  struct per_transfer *leader; /* the first transfer, owns the output */
  struct split_seg *first;     /* all parts in file order */
  struct split_seg *head;      /* first part not yet all in the output */
  struct split_seg *pending;   /* new part waiting for its reply */
  struct split_seg *trial;     /* part added by the trial being judged */
  char *url;                   /* where the added transfers go */
  char *etag;                  /* strong ETag of the file, or NULL */
  char *lastmod;               /* Last-Modified, used when no ETag */
  char *ifrange;               /* If-Range header for added transfers */
  struct curltime t_start;     /* when the first byte was stored */
  struct curltime t_change;    /* when the number of transfers changed */
  struct curltime mark;        /* start of the current speed window */
  timediff_t rtt_ms;           /* round-trip time estimate */
  timediff_t setup_ms;         /* time it takes a new transfer to start */
  curl_off_t total;            /* size of the whole file */
  curl_off_t stored;           /* bytes stored so far, all parts */
  curl_off_t mark_stored;      /* 'stored' at 'mark' */
  curl_off_t rate;             /* bytes/second over the last window */
  curl_off_t prev_rate;        /* the window before that, or 0 */
  curl_off_t rate_before;      /* 'rate' before the last added transfer */
  curl_off_t best;             /* fastest window so far */
  curl_off_t conn_rate;        /* speed per transfer in the last window */
  curl_off_t trial_stored;     /* 'stored' when 'trial' was accepted */
  timediff_t busy_us;          /* time spent storing data */
  timediff_t mark_busy;        /* 'busy_us' at 'mark' */
  CURLcode result;             /* first error, fails the download */
  long connects;               /* connections the added transfers made */
  char errmsg[CURL_ERROR_SIZE]; /* message of the transfer that failed */
  unsigned int live;           /* parts with a running transfer */
  unsigned int top;            /* transfers to keep running */
  unsigned int top_before;     /* 'top' before the pending proposal */
  unsigned int judge_live;     /* transfers while a trial is judged */
  unsigned int max;            /* most transfers allowed */
#ifdef DEBUGBUILD
  unsigned int dbg_next;       /* next debug offset to use */
#endif
  BIT(have_rate);              /* 'rate' is from a full window */
  BIT(steady);                 /* the last two windows were about equal */
  BIT(write_bound);            /* storing the data limited the last window */
  BIT(told_write);             /* said so */
  BIT(refined);                /* rtt_ms/setup_ms from an added transfer */
  BIT(judge);                  /* see if the last added transfer helped */
  BIT(grow);                   /* adding transfers may still help */
  BIT(nomore);                 /* do not split any further */
  BIT(room);                   /* a transfer may be added now */
  BIT(discard);                /* --out-null: nothing is stored */
  BIT(aborted_leader);         /* group_fail() set the leader's 'abort' */
};

static const struct split_cfg *split_cfg(void)
{
  static struct split_cfg cfg;
  static bool init;
  if(!init) {
#ifdef DEBUGBUILD
    /* CURL_DBG_SPLIT=<offset>[,<offset>...] makes test cases deterministic:
       split exactly at these file offsets, as soon as possible, in order */
    const char *env = getenv("CURL_DBG_SPLIT");
    while(env && *env && (cfg.dbg_count < SPLIT_DBG_MAX)) {
      curl_off_t num;
      if(curlx_str_number(&env, &num, CURL_OFF_T_MAX))
        break;
      cfg.dbg_at[cfg.dbg_count++] = num;
      if(curlx_str_single(&env, ','))
        break;
    }
    /* CURL_DBG_SPLIT_UNDO: hand each new part back to the transfer before
       it as soon as it has been accepted */
    cfg.dbg_undo = !!getenv("CURL_DBG_SPLIT_UNDO");
    /* CURL_DBG_SPLIT_FAIL=1: each new part fails as soon as it has been
       accepted; =2: once the transfer before it has stopped at its start,
       so that this one cannot take the bytes back */
    env = getenv("CURL_DBG_SPLIT_FAIL");
    if(env)
      cfg.dbg_fail = (*env == '2') ? 2 : 1;
#endif
    cfg.first_ms = SPLIT_FIRST_MS;
    cfg.window_ms = SPLIT_WINDOW_MS;
    cfg.left_ms = SPLIT_LEFT_MS;
    cfg.wait_ms = SPLIT_WAIT_MS;
    cfg.min_part = SPLIT_MIN_PART;
    cfg.max = SPLIT_MAX;
    init = TRUE;
  }
  return &cfg;
}

bool split_allowed(struct OperationConfig *config, struct per_transfer *per)
{
  struct curl_slist *h;
  if(!config->split || per->uploadfile ||
     (!per->outs.out_null &&
      (!per->outfile || !strcmp(per->outfile, "-") ||
       !per->outs.regular_file)) ||
     config->range || config->encoding || config->tr_encoding ||
     config->raw || config->show_headers || config->no_body ||
     config->customrequest || config->recvpersecond ||
     config->low_speed_limit || config->ignorecl || config->use_ascii ||
     (config->httpversion == CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE) ||
     (config->httpversion == CURL_HTTP_VERSION_3ONLY) ||
     global->libcurl ||
     ((config->httpreq != TOOL_HTTPREQ_UNSPEC) &&
      (config->httpreq != TOOL_HTTPREQ_GET)))
    return FALSE;
  /* a request of our own for a range cannot be combined with ranges */
  for(h = config->headers; h; h = h->next) {
    if(curl_strnequal(h->data, "Range:", 6) ||
       curl_strnequal(h->data, "If-Range:", 9))
      return FALSE;
  }
  return TRUE;
}

/* value of the last response's header 'name', or NULL */
static const char *header(CURL *curl, const char *name)
{
  struct curl_header *h;
  if(curl_easy_header(curl, name, 0, CURLH_HEADER, -1, &h))
    return NULL;
  return h->value;
}

/* Parse "bytes first-last/complete". Returns non-zero on error. */
UNITTEST int split_content_range(const char *v, curl_off_t *first,
                                 curl_off_t *last, curl_off_t *complete)
{
  if(!curl_strnequal(v, "bytes", 5))
    return 1;
  v += 5;
  curlx_str_passblanks(&v);
  if(curlx_str_number(&v, first, CURL_OFF_T_MAX) ||
     curlx_str_single(&v, '-') ||
     curlx_str_number(&v, last, CURL_OFF_T_MAX) ||
     curlx_str_single(&v, '/') ||
     curlx_str_number(&v, complete, CURL_OFF_T_MAX))
    return 1;
  curlx_str_passblanks(&v);
  /* RFC 9110 section 14.4: such a range is invalid */
  if(*v || (*last < *first) || (*complete <= *last))
    return 1;
  return 0;
}

/* TRUE if the Last-Modified time is a strong validator: the Date of the
   same response is at least a second later (RFC 9110 section 8.8.2.2) */
static bool strong_lastmod(const char *lastmod, const char *date)
{
  time_t lm;
  time_t d;
  if(!lastmod || !date)
    return FALSE;
  lm = curl_getdate(lastmod, NULL);
  d = curl_getdate(date, NULL);
  /* time_t is unsigned on some systems */
  return (lm != (time_t)-1) && (d != (time_t)-1) && (d > lm);
}

/* TRUE if the two URLs have the same scheme, host and port */
static bool same_origin(const char *a, const char *b)
{
  static const CURLUPart parts[] = {
    CURLUPART_SCHEME, CURLUPART_HOST, CURLUPART_PORT
  };
  bool same = FALSE;
  CURLU *ua = curl_url();
  CURLU *ub = curl_url();
  if(ua && ub &&
     !curl_url_set(ua, CURLUPART_URL, a, CURLU_GUESS_SCHEME) &&
     !curl_url_set(ub, CURLUPART_URL, b, CURLU_GUESS_SCHEME)) {
    size_t i;
    same = TRUE;
    for(i = 0; same && (i < CURL_ARRAYSIZE(parts)); i++) {
      char *pa = NULL;
      char *pb = NULL;
      if(curl_url_get(ua, parts[i], &pa, CURLU_DEFAULT_PORT) ||
         curl_url_get(ub, parts[i], &pb, CURLU_DEFAULT_PORT) ||
         !curl_strequal(pa, pb))
        same = FALSE;
      curl_free(pa);
      curl_free(pb);
    }
  }
  curl_url_cleanup(ua);
  curl_url_cleanup(ub);
  return same;
}

/* TRUE if the request carries credentials that libcurl would not send to
   another host after a redirect */
static bool has_credentials(struct OperationConfig *config)
{
  struct curl_slist *h;
  /* any method but Basic may authenticate without --user, such as
     Negotiate with a Kerberos ticket */
  if(config->userpwd || config->oauth_bearer || config->aws_sigv4 ||
     config->netrc || config->netrc_opt || config->netrc_file ||
     config->cookies || (config->authtype & ~CURLAUTH_BASIC))
    return TRUE;
  for(h = config->headers; h; h = h->next) {
    if(curl_strnequal(h->data, "Authorization:", 14) ||
       curl_strnequal(h->data, "Cookie:", 7))
      return TRUE;
  }
  return FALSE;
}

/* microseconds to milliseconds, within [lo, hi] */
static timediff_t clamp_ms(curl_off_t us, timediff_t lo, timediff_t hi)
{
  timediff_t ms = (timediff_t)(us / 1000);
  if(ms < lo)
    return lo;
  if(ms > hi)
    return hi;
  return ms;
}

static void group_free(struct split_group *g);
static void part_close(struct split_seg *seg);

/* TRUE if the output is a regular file that parts can be added to, and not
   for example /dev/null or a pipe */
static bool out_regular(struct per_transfer *per)
{
  struct OutStruct *outs = &per->outs;
  curlx_struct_stat st;
  if(outs->out_null)
    return TRUE;
  if(outs->stream)
    return !curlx_fstat(fileno(outs->stream), &st) && S_ISREG(st.st_mode);
  /* not opened yet: a new file is a regular one */
  return curlx_stat(outs->filename, &st) || S_ISREG(st.st_mode);
}

/* The leader's first data has arrived. Create the group if the response
   allows splitting this download. */
static bool split_start(struct per_transfer *per)
{
  CURL *curl = per->curl;
  struct split_group *g;
  struct split_seg *seg;
  const char *str = NULL;
  const char *etag;
  const char *lastmod;
  const char *url = per->url;
  long code = 0;
  long redirects = 0;
  curl_off_t clen = -1;
  curl_off_t start = per->outs.init;
  curl_off_t total;
  curl_off_t t_dns = 0;
  curl_off_t t_conn = 0;
  curl_off_t t_pre = 0;
  curl_off_t t_first = 0;

  if(curl_easy_getinfo(curl, CURLINFO_SCHEME, &str) || !str)
    return FALSE;
  str = proto_token(str);
  if((str != proto_http) && (str != proto_https))
    return FALSE;
  if(curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_METHOD, &str) || !str ||
     strcmp(str, "GET"))
    return FALSE;
  (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  (void)curl_easy_getinfo(curl, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &clen);
  if(clen <= 0)
    return FALSE; /* unknown size */
  if(code == 200) {
    if(start)
      return FALSE;
    total = clen;
  }
  else if(code == 206) {
    /* a resumed download */
    curl_off_t first;
    curl_off_t last;
    str = header(curl, "Content-Range");
    if(!str || split_content_range(str, &first, &last, &total) ||
       (first != start) || (last - first + 1 != clen) || (last != total - 1))
      return FALSE;
  }
  else
    return FALSE;

  /* ranges count bytes of the encoded data, which the tool does not see */
  str = header(curl, "Content-Encoding");
  if(str && !curl_strequal(str, "identity"))
    return FALSE;
  str = header(curl, "Accept-Ranges");
  if(str && curl_strequal(str, "none"))
    return FALSE;

  /* Parts can only be combined if they share a strong validator (RFC 9110
     section 15.3.7.3). If-Range may not carry a date when there is an
     ETag, nor a weak ETag (section 13.1.5). */
  etag = header(curl, "ETag");
  lastmod = header(curl, "Last-Modified");
  if(etag ? !strncmp(etag, "W/", 2) :
     !strong_lastmod(lastmod, header(curl, "Date"))) {
    notef("split: no strong validator, not splitting");
    return FALSE;
  }

  /* The added transfers ask for the final URL directly, so that all parts
     come from the same place. Credentials libcurl would not send there
     after a redirect must not be sent there by the added transfers. */
  (void)curl_easy_getinfo(curl, CURLINFO_REDIRECT_COUNT, &redirects);
  if(redirects) {
    if(curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &url) || !url)
      return FALSE;
    if(!per->config->unrestricted_auth && !same_origin(per->url, url) &&
       has_credentials(per->config)) {
      notef("split: redirected to another host, not splitting");
      return FALSE;
    }
  }
  if(!out_regular(per))
    return FALSE;

  g = curlx_calloc(1, sizeof(*g));
  seg = curlx_calloc(1, sizeof(*seg));
  if(!g || !seg) {
    curlx_free(g);
    curlx_free(seg);
    return FALSE;
  }
  g->leader = per;
  g->first = g->head = seg;
  g->total = total;
  g->url = curlx_strdup(url);
  if(etag) {
    g->etag = curlx_strdup(etag);
    g->ifrange = curl_maprintf("If-Range: %s", etag);
  }
  else {
    g->lastmod = curlx_strdup(lastmod);
    g->ifrange = curl_maprintf("If-Range: %s", lastmod);
  }
  g->max = split_cfg()->max;
  if(global->parallel_host && (global->parallel_host < g->max))
    g->max = global->parallel_host;
  g->live = 1;
  g->top = 1;
  g->grow = TRUE;
  g->room = TRUE;
  g->discard = per->outs.out_null;
  g->t_start = g->t_change = g->mark = curlx_now();
  /* one handshake takes about one round trip; a request takes at least
     one too */
  (void)curl_easy_getinfo(curl, CURLINFO_NAMELOOKUP_TIME_T, &t_dns);
  (void)curl_easy_getinfo(curl, CURLINFO_CONNECT_TIME_T, &t_conn);
  (void)curl_easy_getinfo(curl, CURLINFO_PRETRANSFER_TIME_T, &t_pre);
  (void)curl_easy_getinfo(curl, CURLINFO_STARTTRANSFER_TIME_T, &t_first);
  /* with redirects, libcurl adds up the times of all requests */
  g->rtt_ms = clamp_ms(CURLMAX(t_conn - t_dns, t_first - t_pre) /
                       (redirects + 1), 1, 2000);
  g->setup_ms = clamp_ms(t_first / (redirects + 1), 1, 10000);
  seg->group = g;
  seg->per = per;
  seg->start = start;
  seg->end = seg->req_end = total;
  seg->pos = start + per->outs.bytes;
  seg->cut = -1;
  seg->validated = TRUE;
  per->seg = seg;
  if(!g->url || !g->ifrange || (!g->etag && !g->lastmod)) {
    group_free(g);
    return FALSE;
  }
  return TRUE;
}

/* write to the output file */
static CURLcode out_write(struct split_group *g, const char *buf, size_t len)
{
  struct OutStruct *outs = &g->leader->outs;
  struct OperationConfig *config = g->leader->config;
  if(g->discard)
    return CURLE_OK;
  if(!outs->stream && !tool_create_output_file(outs, config))
    return CURLE_WRITE_ERROR;
  if(fwrite(buf, 1, len, outs->stream) != len)
    return CURLE_WRITE_ERROR;
  /* the output file has exactly 'init + bytes' bytes of the file in order,
     which is what --continue-at and --retry rely on */
  outs->bytes += len;
  if(config->nobuffer && fflush(outs->stream))
    return CURLE_WRITE_ERROR;
  return CURLE_OK;
}

/* store data for this part: the head writes to the output file, the others
   to their part files */
static CURLcode store(struct split_seg *seg, const char *buf, size_t len)
{
  struct split_group *g = seg->group;
  struct curltime t0;
  CURLcode result = CURLE_OK;
  if(!len)
    return CURLE_OK;
  /* only the head part writes to the output file */
  DEBUGASSERT(g->discard || seg->part || (seg == g->head));
  if(!g->discard && !seg->part && (seg != g->head))
    return CURLE_WRITE_ERROR;
  t0 = curlx_now();
  if(seg->part) {
    if(fwrite(buf, 1, len, seg->part) != len)
      result = CURLE_WRITE_ERROR;
  }
  else
    result = out_write(g, buf, len);
  g->busy_us += curlx_timediff_us(curlx_now(), t0);
  if(result)
    return result;
  seg->pos += len;
  g->stored += len;
  if(seg->pos == seg->end)
    seg->done = TRUE;
  return CURLE_OK;
}

/* the part that is to be cut where 'seg' starts */
static struct split_seg *cut_holder(struct split_seg *seg)
{
  struct split_seg *s;
  for(s = seg->group->first; s; s = s->next) {
    if(s->cut == seg->start)
      return s;
  }
  return NULL;
}

/* the proposed part 'seg' is not used: the transfer before it goes on */
static void seg_drop(struct split_seg *seg, const char *reason)
{
  struct split_group *g = seg->group;
  struct split_seg *prev = cut_holder(seg);
  if(prev)
    prev->cut = -1; /* split_tick() unpauses it */
  if(g->pending == seg)
    g->pending = NULL;
  g->nomore = TRUE;
  seg->dropped = TRUE;
  notef("split: not adding a connection: %s", reason);
}

/* Take back the proposed part of 'g' before it got a transfer: the transfer
   before it goes on as if it was never proposed. */
static void seg_withdraw(struct split_group *g)
{
  struct split_seg *seg = g->pending;
  struct split_seg *prev = cut_holder(seg);
  if(prev)
    prev->cut = -1; /* split_tick() unpauses it */
  g->pending = NULL;
  g->judge = FALSE; /* the trial did not start */
  g->top = g->top_before;
#ifdef DEBUGBUILD
  if(split_cfg()->dbg_count && g->dbg_next)
    g->dbg_next--; /* tests: the same offset again, when there is room */
#endif
  curlx_free(seg);
}

/* check the reply of a transfer added for 'seg' */
static const char *seg_check(struct per_transfer *per, struct split_seg *seg)
{
  struct split_group *g = seg->group;
  struct curl_header *h;
  const char *str;
  curl_off_t first;
  curl_off_t last;
  curl_off_t complete;
  curl_off_t clen = -1;
  long code = 0;

  (void)curl_easy_getinfo(per->curl, CURLINFO_RESPONSE_CODE, &code);
  if(code != 206)
    return "the server sent no partial content";
  if(curl_easy_header(per->curl, "Content-Range", 0, CURLH_HEADER, -1, &h) ||
     (h->amount != 1) ||
     split_content_range(h->value, &first, &last, &complete) ||
     (first != seg->start) || (last != seg->end - 1) ||
     (complete != g->total))
    return "the server sent another range";
  (void)curl_easy_getinfo(per->curl, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T,
                          &clen);
  if((clen != -1) && (clen != seg->end - seg->start))
    return "the server sent another amount";
  str = header(per->curl, "Content-Encoding");
  if(str && !curl_strequal(str, "identity"))
    return "the server sent encoded content";
  if(g->etag) {
    str = header(per->curl, "ETag");
    if(!str || strcmp(str, g->etag))
      return "the ETag differs";
  }
  else {
    str = header(per->curl, "Last-Modified");
    if(!str || strcmp(str, g->lastmod))
      return "the Last-Modified time differs";
  }
  return NULL;
}

/* Give the part 'seg' back to the transfer before it, which asked for these
   bytes too and goes on through them. The transfer of 'seg' is stopped and
   what it got is dropped. Returns TRUE if done. */
static bool seg_undo(struct split_seg *seg)
{
  struct split_group *g = seg->group;
  struct split_seg *prev;
  if((seg == g->head) || !seg->per || seg->done || seg->stopped)
    return FALSE;
  for(prev = g->first; prev && (prev->next != seg); prev = prev->next)
    ;
  if(!prev || !prev->per || prev->stopped || (prev->req_end < seg->end))
    return FALSE;
  prev->end = seg->end;
  prev->done = FALSE;
  prev->next = seg->next;
  g->stored -= seg->pos - seg->start;
  if(g->trial == seg)
    g->trial = NULL;
  /* from now on it is a part that was never used: its transfer stops, and
     split_forget() frees it once the transfer is gone */
  seg->dropped = TRUE;
  seg->validated = FALSE;
  seg->per->abort = TRUE;
  part_close(seg);
  g->t_change = curlx_now();
  g->have_rate = FALSE;
  notef("split: bytes %" FMT_OFF_T "-%" FMT_OFF_T " go back to the "
        "connection before", seg->start, seg->end - 1);
  return TRUE;
}

/* The reply for 'seg' is good: the transfer before it stops where it
   starts, and 'seg' gets the rest. */
static void seg_accept(struct split_seg *seg, struct curltime now)
{
  struct split_group *g = seg->group;
  struct split_seg *prev = cut_holder(seg);
  DEBUGASSERT(prev);
  if(!prev)
    return;
  prev->end = seg->start;
  prev->cut = -1; /* split_tick() unpauses it */
  if(prev->pos == prev->end)
    prev->done = TRUE;
  seg->next = prev->next;
  prev->next = seg;
  seg->validated = TRUE;
  g->pending = NULL;
  g->t_change = now;
  g->have_rate = FALSE;
  if(!g->refined && seg->per) {
    /* a fresh connection with a single request: better timings */
    curl_off_t t_dns = 0;
    curl_off_t t_conn = 0;
    curl_off_t t_pre = 0;
    curl_off_t t_first = 0;
    CURL *curl = seg->per->curl;
    (void)curl_easy_getinfo(curl, CURLINFO_NAMELOOKUP_TIME_T, &t_dns);
    (void)curl_easy_getinfo(curl, CURLINFO_CONNECT_TIME_T, &t_conn);
    (void)curl_easy_getinfo(curl, CURLINFO_PRETRANSFER_TIME_T, &t_pre);
    (void)curl_easy_getinfo(curl, CURLINFO_STARTTRANSFER_TIME_T, &t_first);
    g->rtt_ms = clamp_ms(CURLMAX(t_conn - t_dns, t_first - t_pre), 1, 2000);
    g->setup_ms = clamp_ms(t_first, 1, 10000);
    g->refined = TRUE;
  }
  notef("split: bytes %" FMT_OFF_T "-%" FMT_OFF_T " come over another "
        "connection, %u in use", seg->start, seg->end - 1, g->live);
  if(g->judge) {
    /* added to see if more transfers help */
    g->trial = seg;
    g->trial_stored = g->stored;
  }
}

/* Propose that a new transfer gets the bytes from 'at' to the end of
   'target'. */
static void propose(struct split_group *g, struct split_seg *target,
                    curl_off_t at, struct curltime now)
{
  struct split_seg *seg = curlx_calloc(1, sizeof(*seg));
  if(!seg) {
    g->nomore = TRUE;
    return;
  }
  seg->group = g;
  seg->start = seg->pos = at;
  seg->end = seg->req_end = target->end;
  seg->cut = -1;
  seg->t_add = now;
  target->cut = at;
  g->pending = seg;
}

#ifdef DEBUGBUILD
/* tests: split at the next given offset, inside a running part */
static void dbg_split(struct split_group *g, struct curltime now)
{
  const struct split_cfg *cfg = split_cfg();
  while(g->dbg_next < cfg->dbg_count) {
    curl_off_t at = cfg->dbg_at[g->dbg_next];
    struct split_seg *seg;
    for(seg = g->first; seg; seg = seg->next) {
      if(seg->per && !seg->stopped && (seg->cut < 0) &&
         (seg->pos < at) && (at < seg->end))
        break;
    }
    if(!seg) {
      if(at <= g->leader->outs.init + g->leader->outs.bytes)
        g->dbg_next++; /* already passed, skip it */
      return;
    }
    g->dbg_next++;
    g->top_before = g->top;
    propose(g, seg, at, now);
    return;
  }
  g->nomore = TRUE;
}
#endif

/* TRUE if storing the data took more than half of a window of 'ms'
   milliseconds: then the disk, not the network, sets the speed */
UNITTEST bool split_write_bound(timediff_t busy_us, timediff_t ms)
{
  return busy_us * 2 > ms * 1000;
}

/* update the measured speed, over windows that start once the transfers
   have had time to speed up after the last change in their number */
static bool measure(struct split_group *g, struct curltime now)
{
  const struct split_cfg *cfg = split_cfg();
  timediff_t window = CURLMAX(cfg->window_ms, 4 * g->rtt_ms);
  timediff_t ms;
  if(curlx_timediff_ms(g->mark, g->t_change) < 8 * g->rtt_ms) {
    /* the window would include the speed-up after the change */
    g->mark = now;
    g->mark_stored = g->stored;
    g->mark_busy = g->busy_us;
    return FALSE;
  }
  ms = curlx_timediff_ms(now, g->mark);
  if(ms < window)
    return FALSE;
  g->prev_rate = g->have_rate ? g->rate : 0;
  g->rate = (g->stored - g->mark_stored) * 1000 / ms;
  g->write_bound = split_write_bound(g->busy_us - g->mark_busy, ms);
  g->mark = now;
  g->mark_stored = g->stored;
  g->mark_busy = g->busy_us;
  g->have_rate = TRUE;
  if(g->rate > g->best)
    g->best = g->rate;
  /* the number of transfers did not change during the window */
  g->conn_rate = g->rate / g->live;
  /* While TCP still speeds up, every window is faster than the one before.
     A comparison of speeds before and after adding a transfer only means
     something once the speed has settled: within 15 % of the last window. */
  g->steady = g->prev_rate &&
    ((g->rate > g->prev_rate ? g->rate - g->prev_rate :
      g->prev_rate - g->rate) * 100 <= 15 * g->rate);
  return TRUE;
}

/* Going from k to k + 1 transfers is worth it if the total speed grew by at
   least half of the 1/k a per-connection limit would give: +50 %, +25 %,
   +17 % for the 2nd, 3rd and 4th. */
UNITTEST bool split_faster(curl_off_t rate, curl_off_t before,
                           unsigned int k)
{
  return rate * 2 * k >= before * (2 * k + 1);
}

/* TRUE if the speed 'rate' after adding a transfer is about the same as
   'before' (not more than 15 % less), as on a path that one fewer transfer
   already fills */
UNITTEST bool split_full(curl_off_t rate, curl_off_t before)
{
  return rate * 100 >= before * 85;
}

/* TRUE if a transfer that got 'got' of the 'total' bytes that 'live'
   transfers got together had less than half of an even share */
UNITTEST bool split_starved(curl_off_t got, curl_off_t total,
                            unsigned int live)
{
  return got * 2 * live < total;
}

/* A trial did not make the download faster: TRUE if the part it added goes
   back to the transfer before it, which asked for those bytes too. 'got' is
   what the new transfer got of the 'total' bytes since it was accepted. */
UNITTEST bool split_give_back(bool write_bound, curl_off_t rate,
                              curl_off_t before, curl_off_t got,
                              curl_off_t total, unsigned int live)
{
  /* Storing the data is the limit: the part only adds work, as its data is
     written twice, to a part file and then to the output. */
  if(write_bound)
    return TRUE;
  /* The total speed stayed the same and the new transfer got less than half
     of an even share: it only took from the others, the path is full.
     Rather than let it finish its part slowly on its own after the others
     are done, the transfer before it takes the part back and goes on at
     full speed. When the total dropped instead, the connections are slowing
     down on a lossy path (see split_next()) and the new one is kept. */
  return split_full(rate, before) && split_starved(got, total, live);
}

/* What to do now. 'fresh' is TRUE when a speed window just ended with the
   total speed 'rate'; 'best' is the fastest window so far. */
UNITTEST split_step split_next(unsigned int live, unsigned int top,
                               bool fresh, curl_off_t rate, curl_off_t best,
                               bool grow, bool steady, bool write_bound)
{
  /* More transfers cannot help when the data cannot be stored faster, and
     their parts would be written twice: to a part file, then to the
     output. */
  if(write_bound)
    return SPLIT_STEP_NONE;
  /* a transfer that ended is replaced right away */
  if(live < top)
    return SPLIT_STEP_REPLACE;
  /* more transfers are considered once per measured window */
  if(!fresh)
    return SPLIT_STEP_NONE;
  /* The download already ran at 'best' and is now much slower with at least
     as many transfers, so the path has room: add one. On long lossy paths a
     connection starts fast and then slows down for many seconds, which a
     before and after comparison cannot see past. */
  if(rate * 3 < best * 2)
    return SPLIT_STEP_RECOVER;
  /* see if more helps, but only from a settled speed */
  if(grow && steady)
    return SPLIT_STEP_TRY;
  return SPLIT_STEP_NONE;
}

/* Where a new part should start, for a transfer at 'pos' that is to go on
   to 'end' at 'rate' bytes per second, or -1 if it is not worth it. */
UNITTEST curl_off_t split_cut(curl_off_t pos, curl_off_t end,
                              curl_off_t rate, timediff_t setup_ms,
                              timediff_t rtt_ms)
{
  const struct split_cfg *cfg = split_cfg();
  curl_off_t left = end - pos;
  curl_off_t lead;
  curl_off_t at;
  /* worth it only if this transfer has a while to go */
  if((rate <= 0) ||
     (left < rate * CURLMAX(cfg->left_ms, 30 * rtt_ms) / 1000))
    return -1;
  /* The new transfer starts receiving after about 'setup' time, by when the
     old one has got 'lead' more. Cut so both are done about together, and
     move enough to make up for the data in flight that the cut wastes
     (about one round trip's worth). */
  lead = rate * setup_ms / 1000;
  if(lead >= left)
    return -1;
  at = pos + lead + (left - lead) / 2;
  if(end - at < CURLMAX(cfg->min_part, 10 * rate * rtt_ms / 1000))
    return -1;
  return at;
}

/* Maybe propose a new part: a share of what the transfer with the most
   data left still has to get. */
static void split_consider(struct split_group *g, struct curltime now)
{
  const struct split_cfg *cfg = split_cfg();
  struct split_seg *seg;
  struct split_seg *target = NULL;
  curl_off_t left = 0;
  curl_off_t rate;
  curl_off_t at;
  split_step step;
  bool fresh;

  if(g->nomore || g->pending || g->result)
    return;
#ifdef DEBUGBUILD
  if(cfg->dbg_count) {
    if(cfg->dbg_undo) {
      /* give every accepted part back, as after a trial that did not help,
         also from within its own transfer's write callback */
      for(seg = g->first; seg; seg = seg->next) {
        if((seg != g->first) && seg_undo(seg))
          return;
      }
    }
    if(g->room && (g->live < g->max))
      dbg_split(g, now);
    return;
  }
#endif
  fresh = measure(g, now);
  if(fresh && g->judge) {
    /* a trial during which the number of transfers changed again proves
       nothing */
    g->judge = FALSE;
    if(g->live == g->judge_live) {
      if(split_faster(g->rate, g->rate_before, g->judge_live - 1))
        g->top = g->live;
      else {
        notef("split: not faster with %u connections", g->live);
        g->grow = FALSE;
        if(g->trial &&
           split_give_back((bool)g->write_bound, g->rate, g->rate_before,
                           g->trial->pos - g->trial->start,
                           g->stored - g->trial_stored, g->live) &&
           seg_undo(g->trial))
          return; /* the next decision waits for a window without it */
      }
    }
    g->trial = NULL;
  }
  if(g->judge || !g->room || (g->live >= g->max) ||
     (curlx_timediff_ms(now, g->t_start) <
      CURLMAX(cfg->first_ms, 10 * g->rtt_ms)))
    return;
  step = split_next(g->live, g->top, fresh, g->rate, g->best, (bool)g->grow,
                    (bool)g->steady, (bool)g->write_bound);
  if(g->write_bound && !g->told_write) {
    notef("split: the disk is slower than the network, not adding "
          "connections");
    g->told_write = TRUE;
  }
  if(step == SPLIT_STEP_NONE)
    return;
  /* a replacement goes at the speed the transfers had until then */
  rate = (step == SPLIT_STEP_REPLACE) ? g->conn_rate : g->rate / g->live;
  for(seg = g->first; seg; seg = seg->next) {
    if(seg->per && !seg->stopped && !seg->done && (seg->cut < 0) &&
       (seg->end - seg->pos > left)) {
      left = seg->end - seg->pos;
      target = seg;
    }
  }
  if(!target)
    return;
  at = split_cut(target->pos, target->end, rate, g->setup_ms, g->rtt_ms);
  if(at < 0)
    return;
  g->top_before = g->top;
  if(step == SPLIT_STEP_TRY) {
    /* judge the speed afterwards */
    g->judge = TRUE;
    g->judge_live = g->live + 1;
    g->rate_before = g->rate;
  }
  else if(step == SPLIT_STEP_RECOVER)
    g->top = g->live + 1;
  propose(g, target, at, now);
}

bool split_write(struct per_transfer *per, char *buf, size_t len,
                 size_t *retp)
{
  struct split_seg *seg = per->seg;
  struct split_group *g;
  size_t done = 0;
  size_t n;
  curl_off_t room;

  if(!seg) {
    /* only the leader's first data gets here */
    per->split_ok = FALSE; /* decided now, until a retry */
    if(!split_start(per))
      return FALSE;
    seg = per->seg;
  }
  g = seg->group;
  if(g->result || seg->dropped) {
    *retp = CURL_WRITEFUNC_ERROR; /* the download failed or was dropped */
    return TRUE;
  }
  if(!seg->validated) {
    const char *reason = seg_check(per, seg);
    if(reason) {
      seg_drop(seg, reason);
      *retp = CURL_WRITEFUNC_ERROR;
      return TRUE;
    }
    seg_accept(seg, curlx_now());
#ifdef DEBUGBUILD
    if(split_cfg()->dbg_fail == 1) {
      /* tests: as if the connection failed right after the reply */
      *retp = CURL_WRITEFUNC_ERROR;
      return TRUE;
    }
    if(split_cfg()->dbg_fail == 2)
      seg->dbg_fail = TRUE;
#endif
  }
#ifdef DEBUGBUILD
  if(seg->dbg_fail) {
    /* tests: fail once the transfer before this part has stopped at its
       start, and wait until then. By the time libcurl offers the held data
       again, this part may be the head. */
    struct split_seg *prev;
    for(prev = g->first; prev && (prev->next != seg); prev = prev->next)
      ;
    if(prev && prev->per && !prev->stopped) {
      seg->paused = TRUE;
      *retp = CURL_WRITEFUNC_PAUSE;
      return TRUE;
    }
    *retp = CURL_WRITEFUNC_ERROR;
    return TRUE;
  }
#endif
  if(seg->skip) {
    /* data offered again after a pause starts with what is stored */
    done = (seg->skip < (curl_off_t)len) ? (size_t)seg->skip : len;
    seg->skip -= done;
  }
  split_consider(g, curlx_now());
  if(seg->dropped) {
    /* its part went back to the transfer before it */
    *retp = CURL_WRITEFUNC_ERROR;
    return TRUE;
  }

  n = len - done;
  room = seg->end - seg->pos;
  if((seg->cut >= 0) && ((curl_off_t)n > seg->cut - seg->pos)) {
    /* This reaches into a part that another transfer is about to take
       over. Store up to there and wait until that is settled. libcurl
       offers all of this data again later. */
    size_t upto = (size_t)(seg->cut - seg->pos);
    if(store(seg, buf + done, upto)) {
      *retp = CURL_WRITEFUNC_ERROR;
      return TRUE;
    }
    seg->skip = (curl_off_t)(done + upto);
    seg->paused = TRUE;
    *retp = CURL_WRITEFUNC_PAUSE;
    return TRUE;
  }
  if((curl_off_t)n > room) {
    if(seg->end == seg->req_end) {
      /* more than it asked for */
      errorf("split: the server sent more data than asked for");
      *retp = CURL_WRITEFUNC_ERROR;
      return TRUE;
    }
    n = (size_t)room;
  }
  if(store(seg, buf + done, n)) {
    *retp = CURL_WRITEFUNC_ERROR;
    return TRUE;
  }
  if(done + n < len)
    seg->stopped = TRUE; /* the rest belongs to the next part */
  *retp = done + n;
  return TRUE;
}

void split_progress(struct per_transfer *per)
{
  struct split_seg *seg = per->seg;
  if(seg && !seg->dropped && seg->validated) {
    per->dltotal = seg->end - seg->start + per->dlretry;
    per->dlnow = seg->pos - seg->start + per->dlretry;
  }
  else if(seg) {
    /* not (yet) part of the download */
    per->dltotal = 0;
    per->dlnow = 0;
  }
}

bool split_counted(struct per_transfer *per)
{
  return !per->seg || (per->seg->validated && !per->seg->dropped);
}

const char *split_url(struct split_seg *seg)
{
  return seg->group->url;
}

/* create a part file next to the output file */
static FILE *part_open(const char *outfile, char **namep)
{
  struct dynbuf name;
  FILE *file = NULL;
  int i;
  *namep = NULL;
  curlx_dyn_init(&name, strlen(outfile) + 16);
  for(i = 1; i < 100; i++) {
    int fd;
    curlx_dyn_reset(&name);
    if(curlx_dyn_addf(&name, "%s.%d.part", outfile, i))
      break;
    fd = curlx_open(curlx_dyn_ptr(&name), PARTFLAGS, PARTMODE);
    if(fd == -1) {
      if(errno == EEXIST)
        continue;
      break;
    }
    file = curlx_fdopen(fd, "w+b");
    if(!file) {
      curlx_close(fd);
      (void)unlink(curlx_dyn_ptr(&name));
      break;
    }
#ifndef _WIN32
    /* The data stays reachable through the open file until it is closed,
       and nothing is left behind if curl is stopped. */
    if(unlink(curlx_dyn_ptr(&name)))
      *namep = curlx_strdup(curlx_dyn_ptr(&name)); /* remove it later */
#endif
    break;
  }
  curlx_dyn_free(&name);
  return file;
}

static void part_close(struct split_seg *seg)
{
  if(seg->part) {
    curlx_fclose(seg->part);
    seg->part = NULL;
  }
  if(seg->partname) {
    (void)unlink(seg->partname);
    curlx_safefree(seg->partname);
  }
}

/* append what 'seg' has stored in its part file to the output file */
static CURLcode part_append(struct split_seg *seg)
{
  curl_off_t left = seg->pos - seg->start;
  CURLcode result = CURLE_OK;
  struct curltime t0 = curlx_now();
  char *buf = curlx_malloc(SPLIT_COPYSIZE);
  if(!buf)
    return CURLE_OUT_OF_MEMORY;
  if(fflush(seg->part) || fseek(seg->part, 0, SEEK_SET))
    result = CURLE_READ_ERROR;
  while(left && !result) {
    size_t n = (left < SPLIT_COPYSIZE) ? (size_t)left : SPLIT_COPYSIZE;
    if(fread(buf, 1, n, seg->part) != n)
      result = CURLE_READ_ERROR;
    else {
      result = out_write(seg->group, buf, n);
      left -= n;
    }
  }
  curlx_free(buf);
  part_close(seg);
  seg->group->busy_us += curlx_timediff_us(curlx_now(), t0);
  return result;
}

static void group_fail(struct split_group *g, struct per_transfer *per,
                       CURLcode result)
{
  struct split_seg *seg;
  if(g->result)
    return;
  g->result = result;
  g->nomore = TRUE;
  /* the error message to show is the one of the transfer that failed */
  curlx_strcopy(g->errmsg, sizeof(g->errmsg), per->errorbuffer,
                strlen(per->errorbuffer));
  for(seg = g->first; seg; seg = seg->next) {
    if(seg->per && (seg->per != per) && !seg->per->abort) {
      seg->per->abort = TRUE;
      if(seg->per == g->leader)
        g->aborted_leader = TRUE;
    }
  }
  if(g->pending && g->pending->per)
    g->pending->per->abort = TRUE;
}

/* A part failed after it was accepted. If the transfer before it is still
   running and asked for these bytes too, it takes them back, as when a
   split fails at the start. Returns TRUE if so. */
static bool seg_takeback(struct split_seg *seg)
{
  struct split_group *g = seg->group;
  struct split_seg *prev;
  if((seg == g->head) || seg->done)
    return FALSE; /* its data may be in the output file already */
  for(prev = g->first; prev && (prev->next != seg); prev = prev->next)
    ;
  if(!prev || !prev->per || prev->stopped || (prev->req_end < seg->end))
    return FALSE;
  if(g->pending) {
    /* no split now, the parts change under it */
    struct split_seg *p = g->pending;
    seg_drop(p, "a connection failed");
    if(p->per)
      p->per->abort = TRUE; /* split_forget() frees it */
    else {
      part_close(p);
      curl_slist_free_all(p->headers);
      curlx_free(p);
    }
  }
  prev->end = seg->end;
  prev->done = FALSE;
  prev->next = seg->next;
  g->stored -= seg->pos - seg->start;
  g->nomore = TRUE;
  g->t_change = curlx_now();
  g->have_rate = FALSE;
  if(g->trial == seg)
    g->trial = NULL;
  part_close(seg);
  curl_slist_free_all(seg->headers);
  curlx_free(seg);
  notef("split: a connection failed, the one before it takes over");
  return TRUE;
}

/* once the head part is complete, the next part's data goes to the output
   file and that part becomes the head */
static void merge(struct split_group *g)
{
  while(!g->result && g->head->done && g->head->next) {
    struct split_seg *next = g->head->next;
    if(next->part) {
      CURLcode result = part_append(next);
      if(result) {
        group_fail(g, g->leader, result);
        return;
      }
    }
    g->head = next;
  }
}

/* how long a new transfer may take to answer */
static timediff_t split_wait(struct split_group *g)
{
  return CURLMAX(split_cfg()->wait_ms, 3 * g->setup_ms);
}

struct split_seg *split_tick(struct per_transfer *leader, bool room)
{
  struct split_seg *seg = leader->seg;
  struct split_group *g;
  struct curltime now;
  if(!seg || seg->dropped || (seg->group->leader != leader))
    return NULL;
  g = seg->group;
  g->room = room;
  if(!room && g->pending && !g->pending->per)
    /* proposed from within a write callback, where it is not known if
       --parallel-max leaves room for another transfer */
    seg_withdraw(g);
  now = curlx_now();
  if(leader->abort && !g->result)
    /* curl stops all transfers (--fail-early): so do the parts, also one
       paused at a cut, which no progress callback would stop */
    group_fail(g, leader, CURLE_ABORTED_BY_CALLBACK);
  if(g->pending && g->pending->per &&
     (curlx_timediff_ms(now, g->pending->t_add) > split_wait(g))) {
    /* the new transfer is too slow to answer, do without it */
    struct split_seg *slow = g->pending;
    slow->per->abort = TRUE;
    seg_drop(slow, "no reply in time");
  }
  for(seg = g->first; seg; seg = seg->next) {
    if(seg->paused && seg->per && ((seg->cut < 0) || g->result)) {
      /* The cut it waited for is decided: go on, or try again next time if
         that fails (it can run out of memory). The held data comes to the
         write callback again, which may pause the transfer again. */
      seg->paused = FALSE;
      if(curl_easy_pause(seg->per->curl, CURLPAUSE_CONT))
        seg->paused = TRUE;
    }
  }
  merge(g);
  if(g->pending && !g->pending->per && !g->result)
    return g->pending; /* needs a transfer */
  return NULL;
}

CURLcode split_setup(struct per_transfer *per, struct split_seg *seg)
{
  struct split_group *g = seg->group;
  struct OperationConfig *config = per->config;
  struct curl_slist *h;
  struct curl_slist *list = NULL;
  CURL *curl = per->curl;
  char range[64];
  CURLcode result;

  if(!g->discard) {
    seg->part = part_open(g->leader->outs.filename, &seg->partname);
    if(!seg->part)
      return CURLE_WRITE_ERROR;
  }
  for(h = config->headers; h; h = h->next) {
    struct curl_slist *nl = curl_slist_append(list, h->data);
    if(!nl) {
      curl_slist_free_all(list);
      return CURLE_OUT_OF_MEMORY;
    }
    list = nl;
  }
  h = curl_slist_append(list, g->ifrange);
  if(!h) {
    curl_slist_free_all(list);
    return CURLE_OUT_OF_MEMORY;
  }
  seg->headers = h;
  curl_msnprintf(range, sizeof(range), "%" FMT_OFF_T "-%" FMT_OFF_T,
                 seg->start, seg->end - 1);
  result = curl_easy_setopt(curl, CURLOPT_RANGE, range);
  /* not --continue-at's offset, which would replace the range */
  if(!result)
    result = curl_easy_setopt(curl, CURLOPT_RESUME_FROM_LARGE,
                              (curl_off_t)0);
  if(!result)
    result = curl_easy_setopt(curl, CURLOPT_HTTPHEADER, seg->headers);
  /* HTTP/1.1, so that the transfer gets a connection of its own: streams
     sharing an HTTP/2 or HTTP/3 connection share its speed, and clients
     should not open more than one such connection to a server (RFC 9113
     section 9.1) */
  if(!result && (config->httpversion != CURL_HTTP_VERSION_1_0))
    result = curl_easy_setopt(curl, CURLOPT_HTTP_VERSION,
                              (long)CURL_HTTP_VERSION_1_1);
  /* the URL is the final one, and the reply is checked, not acted on */
  if(!result)
    result = curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
  if(!result)
    result = curl_easy_setopt(curl, CURLOPT_FAILONERROR, 0L);
  if(!result)
    result = curl_easy_setopt(curl, CURLOPT_TIMECONDITION,
                              (long)CURL_TIMECOND_NONE);
  /* a transfer that cannot connect before its answer is due is dropped
     then, so do not let it linger until the general connect timeout */
  if(!result) {
    timediff_t wait = split_wait(g);
    if(config->connecttimeout_ms && (config->connecttimeout_ms < wait))
      wait = config->connecttimeout_ms;
    result = curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)wait);
  }
  if(!result && config->timeout_ms) {
    /* --max-time is for the whole download */
    timediff_t left = config->timeout_ms -
      curlx_timediff_ms(curlx_now(), g->leader->start);
    if(left <= 0)
      result = CURLE_OPERATION_TIMEDOUT;
    else
      result = curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)left);
  }
  if(result)
    return result;
  notef("split: asking for bytes %" FMT_OFF_T "-%" FMT_OFF_T
        " over another connection", seg->start, seg->end - 1);
  seg->per = per;
  per->seg = seg;
  g->live++;
  return CURLE_OK;
}

void split_unwanted(struct split_seg *seg)
{
  if(seg->per) {
    /* split_setup() linked a transfer that could not be started */
    seg->per = NULL;
    seg->group->live--;
  }
  seg_drop(seg, "could not start a transfer");
  part_close(seg);
  curl_slist_free_all(seg->headers);
  curlx_free(seg);
}

static void group_free(struct split_group *g)
{
  struct split_seg *seg = g->first;
  g->leader->seg = NULL;
  while(seg) {
    struct split_seg *next = seg->next;
    part_close(seg);
    if(seg->per)
      seg->per->seg = NULL;
    curl_slist_free_all(seg->headers);
    curlx_free(seg);
    seg = next;
  }
  if(g->pending) {
    if(g->pending->per) {
      /* still running: it forgets about it */
      g->pending->per->seg = NULL;
    }
    part_close(g->pending);
    curl_slist_free_all(g->pending->headers);
    curlx_free(g->pending);
  }
  curlx_free(g->url);
  curlx_free(g->etag);
  curlx_free(g->lastmod);
  curl_free(g->ifrange);
  curlx_free(g);
}

/* the output file must now hold the whole file */
static CURLcode out_check(struct split_group *g)
{
  struct OutStruct *outs = &g->leader->outs;
  curlx_struct_stat st;
  if(g->discard)
    return CURLE_OK;
  if(!outs->stream || fflush(outs->stream) ||
     curlx_fstat(fileno(outs->stream), &st) ||
     ((curl_off_t)st.st_size != g->total) ||
     (outs->init + outs->bytes != g->total)) {
    errorf("split: the output file is not complete");
    return CURLE_WRITE_ERROR;
  }
  return CURLE_OK;
}

split_outcome split_xfer_done(struct per_transfer *per, CURLcode *resultp,
                              struct per_transfer **leaderp)
{
  struct split_seg *seg = per->seg;
  struct split_group *g;
  CURLcode result = *resultp;

  *leaderp = NULL;
  if(!seg)
    /* an added transfer that outlived its download has nothing to add */
    return per->split_part ? SPLIT_DROP : SPLIT_NORMAL;
  g = seg->group;
  split_progress(per);
  if(per != g->leader) {
    long n = 0;
    (void)curl_easy_getinfo(per->curl, CURLINFO_NUM_CONNECTS, &n);
    g->connects += n;
  }
  seg->per = NULL;
  g->live--;
  g->t_change = curlx_now();
  g->have_rate = FALSE;
  if(!seg->validated || seg->dropped) {
    /* an added transfer that never took over */
    if(!seg->dropped)
      seg_drop(seg, result ? curl_easy_strerror(result) :
               "the transfer ended without data");
    /* split_forget() frees it, after the easy handle is gone */
  }
  else {
    if((seg->stopped && (result == CURLE_WRITE_ERROR)) ||
       (result && (seg->pos == seg->end))) {
      /* stopped on purpose where the next part begins, or all its bytes
         arrived before the error */
      result = CURLE_OK;
      per->errorbuffer[0] = 0;
    }
    if(!result && (seg->pos != seg->end))
      result = CURLE_PARTIAL_FILE;
    if(per != g->leader)
      per->seg = NULL;
    if(result) {
      if((per == g->leader) || !seg_takeback(seg))
        group_fail(g, per, result);
      else {
        /* its data is gone, the progress meter must not count it */
        per->dlnow = 0;
        per->dltotal = 0;
      }
    }
    else
      merge(g);
  }
  if(g->live) {
    /* more is coming */
    if(per == g->leader)
      return SPLIT_WAIT;
    return SPLIT_DROP;
  }

  /* all transfers of the download have ended */
  result = g->result;
  if(!result) {
    merge(g);
    result = g->result;
    if(!result && (g->head->next || !g->head->done)) {
      errorf("split: parts of the file are missing");
      result = CURLE_PARTIAL_FILE; /* cannot happen */
    }
    if(!result)
      result = out_check(g);
  }
  else {
    if(!g->discard && g->leader->outs.stream)
      (void)fflush(g->leader->outs.stream);
    if(g->errmsg[0])
      curlx_strcopy(g->leader->errorbuffer, CURL_ERROR_SIZE, g->errmsg,
                    strlen(g->errmsg));
  }
  if(g->aborted_leader)
    g->leader->abort = FALSE; /* it may be retried */
  if(g->connects) {
    /* --write-out describes the whole download */
    struct per_transfer *l = g->leader;
    l->split_stats = TRUE;
    l->split_size = g->stored;
    l->split_us = curlx_timediff_us(curlx_now(), l->start);
    l->split_connects = g->connects;
  }
  *leaderp = g->leader;
  *resultp = result;
  group_free(g);
  return SPLIT_FINAL;
}

void split_forget(struct per_transfer *per)
{
  struct split_seg *seg = per->seg;
  if(!seg)
    return;
  per->seg = NULL;
  if(seg->dropped && !seg->validated) {
    /* a dropped part, not linked from its group anymore, which might
       already be gone */
    part_close(seg);
    curl_slist_free_all(seg->headers);
    curlx_free(seg);
  }
  else if(seg->group->leader == per)
    group_free(seg->group); /* the download is abandoned */
  else
    seg->per = NULL;
}
