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

#if !defined(CURL_DISABLE_HTTP) && !defined(CURL_DISABLE_COOKIES)

#include "urldata.h"
#include "cookie.h"
#include "psl.h"
#include "curl_trc.h"
#include "transfer.h"
#include "http.h"
#include "slist.h"
#include "curl_share.h"
#include "strcase.h"
#include "curl_fopen.h"
#include "curl_get_line.h"
#include "curl_memrchr.h"
#include "parsedate.h"
#include "curlx/strdup.h"
#include "curlx/dynbuf.h"
#include "llist.h"
#include "curlx/strparse.h"

/* number of seconds in 400 days */
#define COOKIES_MAXAGE (400 * 24 * 3600)

/* Make sure cookies never expire further away in time than 400 days into the
   future. (from RFC6265bis draft-19)

   For the sake of easier testing, align the capped time to an even 60 second
   boundary. */
static void cap_expires(time_t now, struct tempcookie *co)
{
  if(co->expires && (TIME_T_MAX - COOKIES_MAXAGE - 30) > now) {
    timediff_t cap = now + COOKIES_MAXAGE;
    if(co->expires > cap) {
      cap += 30;
      co->expires = (cap / 60) * 60;
    }
  }
}

static bool cookie_tailmatch(const char *cookie_domain,
                             const size_t cookie_domain_len,
                             const char *hostname,
                             const size_t hostname_len)
{
  if(hostname_len < cookie_domain_len)
    return FALSE;

  if(!curl_strnequal(cookie_domain,
                     hostname + hostname_len - cookie_domain_len,
                     cookie_domain_len))
    return FALSE;

  /*
   * A lead char of cookie_domain is not '.'.
   * RFC6265 4.1.2.3. The Domain Attribute says:
   * For example, if the value of the Domain attribute is
   * "example.com", the user agent will include the cookie in the Cookie
   * header when making HTTP requests to example.com, www.example.com, and
   * www.corp.example.com.
   */
  if(hostname_len == cookie_domain_len)
    return TRUE;
  if('.' == *(hostname + hostname_len - cookie_domain_len - 1))
    return TRUE;
  return FALSE;
}

/*
 * The site the request is made for, as set with CURLOPT_COOKIESITE.
 * Returns NULL when the application did not provide one, in which case
 * SameSite and Partitioned are not evaluated at all.
 */
static const char *cookie_site(struct Curl_easy *data)
{
  const char *site = CURL_EASY_STR(data, STRING_COOKIESITE);
  return (site && *site) ? site : NULL;
}

/*
 * Return the host part of a site string, "http://host" or "https://host",
 * and set *secure to TRUE for https. Returns NULL when the string does not
 * start with one of the two schemes.
 */
static const char *cookie_site_host(const char *site, bool *secure)
{
  if(checkprefix("https://", site)) {
    *secure = TRUE;
    return site + 8;
  }
  if(checkprefix("http://", site)) {
    *secure = FALSE;
    return site + 7;
  }
  return NULL;
}

/*
 * Check a string given to CURLOPT_COOKIESITE: "http://" or "https://"
 * followed by a hostname and nothing else, no port number or path. The string
 * is written to the cookie jar as partition key, another reason to only
 * accept hostname characters.
 */
bool Curl_cookie_site_ok(const char *site)
{
  bool secure;
  const char *p = cookie_site_host(site, &secure);
  if(!p)
    return FALSE;
  if(*p == '[') {
    /* a bracketed IPv6 address */
    for(p++; *p && (*p != ']'); p++)
      if(!ISXDIGIT(*p) && (*p != ':') && (*p != '.'))
        return FALSE;
    return (*p == ']') && !p[1];
  }
  if(!ISALNUM(*p))
    return FALSE;
  for(; *p; p++)
    if(!ISALNUM(*p) && (*p != '-') && (*p != '.') && (*p != '_'))
      return FALSE;
  return TRUE;
}

/*
 * The partition key for a host of 'len' bytes: "scheme://host" in lowercase,
 * without a trailing dot and with brackets around an IPv6 address. Returns
 * NULL on out of memory.
 */
static char *cookie_host_key(const char *host, size_t len, bool secure)
{
  bool ipv6 = memchr(host, ':', len) && (*host != '[');
  char *key;
  if(len && (host[len - 1] == '.'))
    len--;
  key = curl_maprintf("%s://%s%.*s%s", secure ? "https" : "http",
                      ipv6 ? "[" : "", (int)len, host, ipv6 ? "]" : "");
  if(key)
    Curl_strntolower(key, key, strlen(key));
  return key;
}

/*
 * The partition key of a site string: its canonical form. Returns NULL on out
 * of memory or when the string is not a site.
 */
static char *cookie_site_canon(const char *site)
{
  bool secure;
  const char *host = cookie_site_host(site, &secure);
  return host ? cookie_host_key(host, strlen(host), secure) : NULL;
}

/*
 * Check if the request host is "same-site" with the site the request is made
 * for, a string accepted by Curl_cookie_site_ok(). It is when the scheme of
 * the site matches the one of the request and the host is the host of the
 * site or a subdomain of it. The site is used as given, libcurl does not
 * shorten it.
 *
 * @unittest 1927
 */
UNITTEST bool cookie_same_site(const char *site, const char *host,
                               bool secure);
UNITTEST bool cookie_same_site(const char *site, const char *host,
                               bool secure)
{
  bool ssecure = FALSE;
  const char *shost = cookie_site_host(site, &ssecure);
  size_t slen, hlen;
  char hbuf[256];

  if(!shost || (ssecure != secure))
    return FALSE; /* not a site, or https versus http */
  slen = strlen(shost);
  if(slen && (shost[slen - 1] == '.'))
    slen--; /* a trailing dot does not make another site */
  if(slen && (*shost == '[')) {
    /* the request host is given without brackets */
    shost++;
    slen = (slen >= 2) ? slen - 2 : 0;
  }
  hlen = strlen(host);
  if(hlen && (host[hlen - 1] == '.')) {
    if(hlen >= sizeof(hbuf))
      return FALSE;
    memcpy(hbuf, host, hlen - 1);
    hbuf[hlen - 1] = 0;
    host = hbuf;
    hlen--;
  }
  if(!slen || !hlen)
    return FALSE;
  if((hlen == slen) && curl_strnequal(host, shost, slen))
    return TRUE;
  if(Curl_is_ipaddr(host))
    return FALSE; /* IP addresses have no subdomains */
  return cookie_tailmatch(shost, slen, host, hlen);
}

/*
 * The partition key of a request. When the request is a navigation
 * (CURLCOOKIE_NAVIGATION), the page it loads becomes the top-level site and
 * the key is the scheme and host of the request. Otherwise the key is the
 * site the request is made for. Returns NULL on out of memory.
 */
static char *cookie_partition_key(struct Curl_easy *data, const char *site,
                                  const char *host, bool secure)
{
  if(data->set.cookie_navigation)
    return cookie_host_key(host, strlen(host), secure);
  return cookie_site_canon(site);
}

/* TRUE when the request is done with a "safe" method: GET, HEAD, OPTIONS,
   TRACE or QUERY. Uses the same method selection as the request itself, so
   that a custom method ignored after a redirect does not count. */
static bool cookie_safe_method(struct Curl_easy *data)
{
  const char *method = NULL;
  Curl_HttpReq httpreq;

  if(!data->conn)
    return FALSE;
  Curl_http_method(data, &method, &httpreq);
  return method &&
    (!strcmp(method, "GET") || !strcmp(method, "HEAD") ||
     !strcmp(method, "OPTIONS") || !strcmp(method, "TRACE") ||
     !strcmp(method, "QUERY"));
}

/* forget attributes read from a "#curl:" line */
static void cookie_clear_pending(struct CookieInfo *ci)
{
  curlx_safefree(ci->pending_partkey);
  ci->pending_samesite = COOKIE_SAMESITE_DEFAULT;
  ci->pending = FALSE;
}

/*
 * Parse a "#curl: <attributes>" line of a cookie file, holding the SameSite
 * and Partitioned attributes of the cookie on the following line, as
 * "SameSite=<value>" and "Partitioned=<partition key>" separated by ';'. A
 * "Partitioned" without a key is ignored.
 */
static CURLcode cookie_parse_attrline(struct CookieInfo *ci, const char *p)
{
  cookie_clear_pending(ci);
  while(*p) {
    struct Curl_str name, val;

    curlx_str_passblanks(&p);
    if(!*p || ISNEWLINE(*p))
      break;
    if(curlx_str_cspn(&p, &name, ";=\r\n"))
      return CURLE_OK; /* malformed, ignore the line */
    curlx_str_trimblanks(&name);
    curlx_str_init(&val);
    if(!curlx_str_single(&p, '=')) {
      if(!curlx_str_cspn(&p, &val, ";\r\n"))
        curlx_str_trimblanks(&val);
    }
    if(curlx_str_casecompare(&name, "SameSite")) {
      if(curlx_str_casecompare(&val, "Strict"))
        ci->pending_samesite = COOKIE_SAMESITE_STRICT;
      else if(curlx_str_casecompare(&val, "Lax"))
        ci->pending_samesite = COOKIE_SAMESITE_LAX;
      else if(curlx_str_casecompare(&val, "None"))
        ci->pending_samesite = COOKIE_SAMESITE_NONE;
      else
        ci->pending_samesite = COOKIE_SAMESITE_DEFAULT;
    }
    else if(curlx_str_casecompare(&name, "Partitioned") &&
            curlx_strlen(&val)) {
      curlx_free(ci->pending_partkey);
      ci->pending_partkey = curlx_memdup0(curlx_str(&val),
                                          curlx_strlen(&val));
      if(!ci->pending_partkey)
        return CURLE_OUT_OF_MEMORY;
    }
    /* unknown attributes are ignored */
    if(curlx_str_single(&p, ';'))
      break;
  }
  ci->pending = TRUE;
  ci->attrs_used = TRUE;
  return CURLE_OK;
}

/* the cookie line following a "#curl:" line gets its attributes */
static void cookie_apply_pending(struct CookieInfo *ci, struct tempcookie *co)
{
  if(ci->pending) {
    co->samesite = ci->pending_samesite;
    co->partkey = ci->pending_partkey; /* ownership moves to the cookie */
    ci->pending_partkey = NULL;
  }
  cookie_clear_pending(ci);
}

/*
 * matching cookie path and URL path
 * RFC6265 5.1.4 Paths and Path-Match
 */
static bool pathmatch(const char *cookie_path, const char *uri_path)
{
  size_t cookie_path_len;
  size_t uri_path_len;
  bool ret = FALSE;

  /* cookie_path must not have last '/' separator. ex: /sample */
  cookie_path_len = strlen(cookie_path);
  if(cookie_path_len == 1) {
    /* cookie_path must be '/' */
    return TRUE;
  }

  /* #-fragments are already cut off! */
  if(strlen(uri_path) == 0 || uri_path[0] != '/')
    uri_path = "/";

  /*
   * here, RFC6265 5.1.4 says
   *  4. Output the characters of the uri-path from the first character up
   *     to, but not including, the right-most %x2F ("/").
   *  but URL path /hoge?fuga=xxx means /hoge/index.cgi?fuga=xxx in some site
   *  without redirect.
   *  Ignore this algorithm because /hoge is uri path for this case
   *  (uri path is not /).
   */

  uri_path_len = strlen(uri_path);

  if(uri_path_len < cookie_path_len)
    goto pathmatched;

  /* not using checkprefix() because matching should be case-sensitive */
  if(strncmp(cookie_path, uri_path, cookie_path_len))
    goto pathmatched;

  /* The cookie-path and the uri-path are identical. */
  if(cookie_path_len == uri_path_len) {
    ret = TRUE;
    goto pathmatched;
  }

  /* here, cookie_path_len < uri_path_len */
  if(uri_path[cookie_path_len] == '/') {
    ret = TRUE;
    goto pathmatched;
  }

pathmatched:
  return ret;
}

/*
 * Return the top-level domain, for optimal hashing.
 */
static const char *get_top_domain(const struct Curl_str *domain,
                                  size_t *outlen)
{
  size_t len = curlx_strlen(domain);
  const char *first = NULL, *last;
  const char *domainp = curlx_str(domain);

  if(len) {
    last = memrchr(domainp, '.', len);
    if(last) {
      first = memrchr(domainp, '.', (last - domainp));
      if(first)
        len -= (++first - domainp);
    }
  }

  if(outlen)
    *outlen = len;

  return first ? first : domainp;
}

/* Avoid C1001, an "internal error" with MSVC14 */
#if defined(_MSC_VER) && (_MSC_VER == 1900)
#pragma optimize("", off)
#endif

/*
 * A case-insensitive hash for the cookie domains.
 */
static size_t cookie_hash_domain(const char *domain, const size_t len)
{
  const char *end = domain + len;
  size_t h = 5381;

  while(domain < end) {
    size_t j = (size_t)Curl_raw_toupper(*domain++);
    h += h << 5;
    h ^= j;
  }

  return (h % COOKIE_HASH_SIZE);
}

#if defined(_MSC_VER) && (_MSC_VER == 1900)
#pragma optimize("", on)
#endif

/*
 * Hash this domain. Must not be IP address only.
 */
static size_t cookiehash(const struct Curl_str *domain)
{
  const char *top;
  size_t len;

  if(!curlx_strlen(domain))
    return 0;

  top = get_top_domain(domain, &len);
  return cookie_hash_domain(top, len);
}

/*
 * cookie path sanitize. No alloc or strdup.
 */
static void sanitize_cookie_path(struct Curl_str *dest,
                                 const char *cookie_path, size_t len)
{
  /* some sites send path attribute within '"'. */
  if(len && (cookie_path[0] == '\"')) {
    cookie_path++;
    len--;

    if(len && (cookie_path[len - 1] == '\"'))
      len--;
  }

  /* RFC6265 5.2.4 The Path Attribute */
  if(!len || (cookie_path[0] != '/'))
    /* Let cookie-path be the default-path. */
    curlx_str_assign(dest, "/", 1);
  else {
    /* remove trailing slash when path is non-empty */
    if(len > 1 && cookie_path[len - 1] == '/')
      len--;

    curlx_str_assign(dest, cookie_path, len);
  }
}

/*
 * strstore
 *
 * Store pointers and length. No malloc or strdup.
 */
static void strstore(struct Curl_str *dest, const char *str, size_t len)
{
  DEBUGASSERT(dest);
  curlx_str_assign(dest, str, len);
}

/*
 * remove_expired
 *
 * Remove expired cookies from the hash by inspecting the expires timestamp on
 * each cookie in the hash, freeing and deleting any where the timestamp is in
 * the past. If the cookiejar has recorded the next timestamp at which one or
 * more cookies expire, then processing will exit early in case this timestamp
 * is in the future.
 */
static void remove_expired(struct CookieInfo *ci)
{
  struct Cookie *co;
  curl_off_t now;
  unsigned int i;

  if(!ci->numcookies)
    return;

  now = (curl_off_t)time(NULL);
  /*
   * If the earliest expiration timestamp in the jar is in the future we can
   * skip scanning the whole jar and instead exit early as there will not be
   * any cookies to evict. If we need to evict, reset the next_expiration
   * counter in order to track the next one. In case the recorded first
   * expiration is the max offset, then perform the safe fallback of checking
   * all cookies.
   */
  if(now < ci->next_expiration &&
     ci->next_expiration != CURL_OFF_T_MAX)
    return;
  else
    ci->next_expiration = CURL_OFF_T_MAX;

  for(i = 0; i < COOKIE_HASH_SIZE; i++) {
    struct Curl_llist_node *n;
    struct Curl_llist_node *e = NULL;

    for(n = Curl_llist_head(&ci->cookielist[i]); n; n = e) {
      co = Curl_node_elem(n);
      e = Curl_node_next(n);
      if(co->expires) {
        if(co->expires < now) {
          Curl_node_remove(n);
          curlx_free(co);
          ci->numcookies--;
        }
        else if(co->expires < ci->next_expiration)
          /*
           * If this cookie has an expiration timestamp earlier than what we
           * have seen so far then record it for the next round of expirations.
           */
          ci->next_expiration = co->expires;
      }
    }
  }
}

#ifndef USE_LIBPSL
/* Make sure domain contains a dot or is localhost. */
static bool bad_domain(const char *domain, size_t len)
{
  if((len == 9) && curl_strnequal(domain, "localhost", 9))
    return FALSE;
  else {
    /* there must be a dot present, but that dot must not be a trailing dot */
    const char *dot = memchr(domain, '.', len);
    if(dot) {
      size_t i = dot - domain;
      if((len - i) > 1)
        /* the dot is not the last byte */
        return FALSE;
    }
  }
  return TRUE;
}
#endif

/* RFC 6265 section 4.1.1 says a server should accept this range:

   cookie-octet    = %x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E

   Yet, Firefox and Chrome as of June 2022 accept space, comma and
   double-quotes fine. The prime reason for filtering out control bytes is that
   some HTTP servers return 400 for requests that contain such.
 */
static bool invalid_octets(const char *ptr, size_t len)
{
  const unsigned char *p = (const unsigned char *)ptr;
  /* Reject all bytes \x01 - \x1f + \x7f */
  while(len--) {
    if((*p < 0x20) || (*p == 0x7f))
      return TRUE;
    p++;
  }
  return FALSE;
}

/* The maximum length we accept a date string for the 'expire' keyword. The
   standard date formats are within the 30 bytes range. This adds an extra
   margin to make sure it realistically works with what is used out there. */
#define MAX_DATE_LENGTH 80

#define COOKIE_NAME   0
#define COOKIE_VALUE  1
#define COOKIE_DOMAIN 2
#define COOKIE_PATH   3

#define COOKIE_PIECES 4 /* the list above */

static void storecookie(struct tempcookie *co, const struct Curl_str *cp,
                        const char *path, const char *domain)
{
  size_t plen = 0;
  strstore(&co->name, curlx_str(&cp[COOKIE_NAME]),
           curlx_strlen(&cp[COOKIE_NAME]));
  strstore(&co->value, curlx_str(&cp[COOKIE_VALUE]),
           curlx_strlen(&cp[COOKIE_VALUE]));

  if(curlx_strlen(&cp[COOKIE_PATH])) {
    path = curlx_str(&cp[COOKIE_PATH]);
    plen = curlx_strlen(&cp[COOKIE_PATH]);
  }
  else if(path) {
    /* No path was given in the header line, set the default */
    const char *endslash = strrchr(path, '/');
    if(endslash)
      plen = endslash - path + 1; /* include end slash */
    else
      plen = strlen(path);
  }

  sanitize_cookie_path(&co->path, path, plen);

  if(curlx_strlen(&cp[COOKIE_DOMAIN]))
    strstore(&co->domain, curlx_str(&cp[COOKIE_DOMAIN]),
             curlx_strlen(&cp[COOKIE_DOMAIN]));
  else if(domain) {
    /* no domain was given in the header line, set the default */
    strstore(&co->domain, domain, strlen(domain));
  }
}

/*
 * Parse the first name/value pair of the cookie header, which is the actual
 * cookie name and value.
 */
static bool parse_first_pair(struct Curl_easy *data, struct tempcookie *co,
                             struct Curl_str *cookie,
                             struct Curl_str *name,
                             struct Curl_str *val,
                             bool sep)
{
  /* The first name/value pair is the actual cookie name */
  if(!sep || !curlx_strlen(name)) {
    infof(data, "invalid cookie, dropped");
    return FALSE;
  }

  /*
   * Check for too long individual name or contents. Chrome and Firefox
   * support 4095 or 4096 bytes combo
   */
  if((curlx_strlen(name) + curlx_strlen(val)) > MAX_NAME) {
    infof(data, "oversized cookie dropped, name/val %zu + %zu bytes",
          curlx_strlen(name), curlx_strlen(val));
    return FALSE;
  }

  /* Check if we have a reserved prefix set. */
  if(!strncmp("__Secure-", curlx_str(name), 9))
    co->prefix_secure = TRUE;
  else if(!strncmp("__Host-", curlx_str(name), 7))
    co->prefix_host = TRUE;

  cookie[COOKIE_NAME] = *name;
  cookie[COOKIE_VALUE] = *val;
  return TRUE;
}

static bool parse_domain(struct Curl_easy *data, struct tempcookie *co,
                         struct Curl_str *cookie_domain,
                         struct Curl_str *val,
                         const char **domainp)
{
  bool is_ip;
  const char *domain = *domainp;
  const char *v = curlx_str(val);
  /*
   * Now, we make sure that our host is within the given domain, or
   * the given domain is not valid and thus cannot be set.
   */

  if('.' == *v)
    curlx_str_nudge(val, 1);

#ifndef USE_LIBPSL
  /*
   * Without PSL we do not know when the incoming cookie is set on a
   * TLD or otherwise "protected" suffix. To reduce risk, we require a
   * dot OR the exact hostname being "localhost".
   */
  if(bad_domain(curlx_str(val), curlx_strlen(val))) {
    *domainp = ":";
    domain = ":";
  }
#endif

  is_ip = Curl_is_ipaddr(domain ? domain : curlx_str(val));

  if(!domain ||
     (is_ip &&
      !strncmp(curlx_str(val), domain, curlx_strlen(val)) &&
      (curlx_strlen(val) == strlen(domain))) ||
     (!is_ip && cookie_tailmatch(curlx_str(val),
                                 curlx_strlen(val), domain, strlen(domain)))) {
    *cookie_domain = *val;
    if(!is_ip)
      co->tailmatch = TRUE; /* we always do that if the domain name was
                               given */
  }
  else {
    /*
     * We did not get a tailmatch and then the attempted set domain is
     * not a domain to which the current host belongs. Mark as bad.
     */
    infof(data, "skipped cookie with bad tailmatch domain: %.*s",
          (int)curlx_strlen(val), curlx_str(val));
    return FALSE;
  }
  return TRUE;
}

static void parse_maxage(struct tempcookie *co, struct Curl_str *val,
                         time_t *nowp)
{
  curl_off_t age;
  int rc;
  const char *start = curlx_str(val);
  const char *maxage = start;
  bool negative;
  bool quote = FALSE;
  if(*maxage == '\"') {
    maxage++;
    quote = TRUE;
  }
  /* RFC 6265bis allows a negative value for unexplicable reasons */
  negative = !curlx_str_single(&maxage, '-');
  rc = curlx_str_number(&maxage, &age, CURL_OFF_T_MAX);
  if(rc == STRE_OVERFLOW) {
    /* On overflow the number parser leaves maxage at the first digit. */
    while(ISDIGIT(*maxage))
      maxage++;
    age = CURL_OFF_T_MAX;
  }
  else if(rc)
    return;
  /* Reject malformed values before changing the cookie's expiry. */
  if(quote && curlx_str_single(&maxage, '\"'))
    return;
  if((size_t)(maxage - start) != curlx_strlen(val))
    return;
  if(negative && (rc == STRE_OVERFLOW)) {
    /* Keep the established Expires precedence for negative overflow. */
    co->expires = 1;
    return;
  }
  if(!*nowp)
    *nowp = time(NULL);
  if(negative || !age)
    co->expires = 1; /* expire now */
  else if(CURL_OFF_T_MAX - *nowp < age)
    co->expires = CURL_OFF_T_MAX;
  else
    co->expires = age + *nowp;
  co->maxage = TRUE;
  cap_expires(*nowp, co);
}

static void parse_expires(struct tempcookie *co, struct Curl_str *val,
                          time_t *nowp)
{
  /*
   * Let max-age have priority. Otherwise the last expires wins.
   *
   * If the date cannot get parsed for whatever reason, the attribute is
   * ignored. Without any valid date, the cookie is a session cookie.
   */
  if(!co->maxage && (curlx_strlen(val) < MAX_DATE_LENGTH)) {
    char dbuf[MAX_DATE_LENGTH + 1];
    time_t date = 0;
    memcpy(dbuf, curlx_str(val), curlx_strlen(val));
    dbuf[curlx_strlen(val)] = 0;
    if(!Curl_getdate_capped(dbuf, &date)) {
      if(!date)
        date++;
      co->expires = (curl_off_t)date;
    }
    if(!*nowp)
      *nowp = time(NULL);
    cap_expires(*nowp, co);
  }
}

/* the string might be within double quotes */
static bool starts_with_slash(struct Curl_str *val)
{
  const char *p = curlx_str(val);
  size_t n = curlx_strlen(val);
  if((n > 1) && (*p == '\"')) {
    p++;
    n--;
  }
  return *p == '/';
}

/* return the COOKIE_SAMESITE_* value for a SameSite attribute value,
   unknown or missing values are treated as "Default" */
static unsigned char parse_samesite(struct Curl_str *val)
{
  if(curlx_str_casecompare(val, "strict"))
    return COOKIE_SAMESITE_STRICT;
  if(curlx_str_casecompare(val, "lax"))
    return COOKIE_SAMESITE_LAX;
  if(curlx_str_casecompare(val, "none"))
    return COOKIE_SAMESITE_NONE;
  return COOKIE_SAMESITE_DEFAULT;
}

/*
 * this function returns errors on OOM etc, not for cookie format problems
 * @unittest 3308
 */
UNITTEST CURLcode parse_cookie_header(struct Curl_easy *data,
                                      struct tempcookie *co,
                                      bool *okay, /* if the cookie was fine */
                                      const char *ptr, /* the header */
                                      const char *domain, /* default domain */
                                      /* full path used when cookie is set */
                                      const char *path,
                                      bool secure_origin);
UNITTEST CURLcode parse_cookie_header(struct Curl_easy *data,
                                      struct tempcookie *co,
                                      bool *okay, /* if the cookie was fine */
                                      const char *ptr, /* the header */
                                      const char *domain, /* default domain */
                                      /* full path used when cookie is set */
                                      const char *path,
                                      bool secure_origin)
{
  /* This line was read off an HTTP-header */
  time_t now = 0;
  CURLcode result = CURLE_OK;
  struct Curl_str cookie[COOKIE_PIECES];
  *okay = FALSE;

  /* memset instead of initializer because gcc 4.8.1 is silly */
  memset(cookie, 0, sizeof(cookie));
  if(strlen(ptr) > MAX_COOKIE_LINE)
    return CURLE_OK;

  while(*ptr && (*ptr != '\r') && (*ptr != '\n')) {
    struct Curl_str name;
    struct Curl_str val;
    bool sep = FALSE;
    bool bad_octets = FALSE;
    bool got_tab = FALSE;
    const char *namestart, *nameend;

    /* skip leading blanks */
    while(ISBLANK(*ptr))
      ptr++;

    namestart = ptr;
    nameend = ptr;
    while(*ptr && (*ptr != '=') && (*ptr != ';') && !ISNEWLINE(*ptr)) {
      unsigned char c = (unsigned char)*ptr++;
      if(c == 0x09)
        got_tab = TRUE;
      else if((c < 0x20) || (c == 0x7f))
        bad_octets = TRUE;
      else if(got_tab && !ISBLANK(c))
        /* tabs are ok last, but not within the name */
        bad_octets = TRUE;
      if(!ISBLANK(c))
        nameend = ptr;
    }

    if(bad_octets) {
      infof(data, "invalid octets in name, cookie dropped");
      return CURLE_OK;
    }

    curlx_str_assign(&name, namestart, nameend - namestart);

    if(*ptr == '=') {
      const char *valstart, *valend;
      got_tab = FALSE;
      ptr++;
      sep = TRUE;
      while(ISBLANK(*ptr))
        ptr++;
      valstart = ptr;
      valend = ptr;
      while(*ptr && (*ptr != ';') && !ISNEWLINE(*ptr)) {
        unsigned char c = (unsigned char)*ptr++;
        if(c == 0x09)
          got_tab = TRUE;
        else if((c < 0x20) || (c == 0x7f))
          bad_octets = TRUE;
        else if(got_tab && !ISBLANK(c))
          /* tabs are ok last, but not within the value */
          bad_octets = TRUE;
        if(!ISBLANK(c))
          valend = ptr;
      }
      if(bad_octets) {
        infof(data, "invalid octets in value, cookie dropped");
        return CURLE_OK;
      }
      curlx_str_assign(&val, valstart, (size_t)(valend - valstart));
    }
    else
      curlx_str_init(&val);

    if(!curlx_strlen(&cookie[COOKIE_NAME])) {
      if(!parse_first_pair(data, co, cookie, &name, &val, sep))
        return CURLE_OK;
    }
    else {
      size_t nlen = curlx_strlen(&name);
      const char *nstr = curlx_str(&name);
      switch(nlen) {
      case 4: /* path */
        if(sep && curl_strnequal(nstr, "path", 4) && starts_with_slash(&val))
          cookie[COOKIE_PATH] = val;
        /* ignore invalid path attributes; storecookie() computes the
           default path. */
        break;
      case 6: /* secure, domain */
        if(curl_strnequal(nstr, "secure", 6)) {
          if(secure_origin)
            co->secure = TRUE;
          else {
            infof(data, "skipped cookie because not 'secure'");
            return CURLE_OK;
          }
        }
        else if(sep && curl_strnequal(nstr, "domain", 6)) {
          if(curlx_strlen(&val) &&
             !parse_domain(data, co, &cookie[COOKIE_DOMAIN], &val, &domain))
            return CURLE_OK;
        }
        break;
      case 7: /* max-age, expires */
        if(sep && curlx_strlen(&val)) {
          if(curl_strnequal(nstr, "max-age", 7))
            parse_maxage(co, &val, &now);
          else if(curl_strnequal(nstr, "expires", 7))
            parse_expires(co, &val, &now);
        }
        break;
      case 8: /* httponly, samesite */
        if(curl_strnequal(nstr, "httponly", 8))
          co->httponly = TRUE;
        else if(curl_strnequal(nstr, "samesite", 8))
          co->samesite = parse_samesite(&val);
        break;
      case 11: /* partitioned */
        if(curl_strnequal(nstr, "partitioned", 11))
          co->partitioned = TRUE;
        break;
      }
    }

    if(*ptr == ';')
      ptr++;
    else
      break;
  }

  if(curlx_strlen(&cookie[COOKIE_NAME])) {
    /* the header was fine, now store the data */
    storecookie(co, &cookie[0], path, domain);
    *okay = TRUE;
  }
  return result;
}

static CURLcode parse_netscape(struct tempcookie *co,
                               const struct CookieInfo *ci,
                               bool *okay,
                               const char *lineptr,
                               bool secure_origin)
{
  /*
   * This line is NOT an HTTP header style line, we do offer support for
   * reading the odd netscape cookies-file format here
   */
  const char *ptr, *next;
  int fields;
  size_t len;
  *okay = FALSE;

  /*
   * In 2008, Internet Explorer introduced HTTP-only cookies to prevent XSS
   * attacks. Cookies marked httpOnly are not accessible to JavaScript. In
   * Firefox's cookie files, they are prefixed #HttpOnly_ and the rest
   * remains as usual, so we skip 10 characters of the line.
   */
  if(!strncmp(lineptr, "#HttpOnly_", 10)) {
    lineptr += 10;
    co->httponly = TRUE;
  }

  if(lineptr[0] == '#')
    /* do not even try the comments */
    return CURLE_OK;

  /*
   * Now loop through the fields and init the struct we already have
   * allocated
   */
  fields = 0;
  for(next = lineptr; next; fields++) {
    ptr = next;
    len = strcspn(ptr, "\t\r\n");
    next = (ptr[len] == '\t' ? &ptr[len + 1] : NULL);
    switch(fields) {
    case 0:
      if(ptr[0] == '.') { /* skip preceding dots */
        ptr++;
        len--;
      }
      if(!len)
        return CURLE_OK;
      strstore(&co->domain, ptr, len);
      break;
    case 1:
      /*
       * flag: A TRUE/FALSE value indicating if all machines within a given
       * domain can access the variable. Set TRUE when the cookie says
       * .example.com and to false when the domain is complete www.example.com
       */
      co->tailmatch = !!curl_strnequal(ptr, "TRUE", len);
      break;
    case 2:
      /* The file format allows the path field to remain not filled in */
      if(strncmp("TRUE", ptr, len) && strncmp("FALSE", ptr, len)) {
        /* only if the path does not look like a boolean option! */
        sanitize_cookie_path(&co->path, ptr, len);
        break;
      }
      else {
        /* this does not look like a path, make one up! */
        strstore(&co->path, "/", 1);
      }
      fields++; /* add a field and fall down to secure */
      FALLTHROUGH();
    case 3:
      co->secure = FALSE;
      if(curl_strnequal(ptr, "TRUE", len)) {
        if(secure_origin || ci->running)
          co->secure = TRUE;
        else
          return CURLE_OK;
      }
      break;
    case 4:
      if(curlx_str_number(&ptr, &co->expires, CURL_OFF_T_MAX))
        return CURLE_OK;
      break;
    case 5:
      if(!len)
        /* reject blank names */
        return CURLE_OK;
      strstore(&co->name, ptr, len);

      /* For Netscape file format cookies we check prefix on the name. These
         prefixes are matched case sensitively, same as on the header path and
         as the 6265bis document specifies. */
      if(len >= 9 && !memcmp("__Secure-", ptr, 9))
        co->prefix_secure = TRUE;
      else if(len >= 7 && !memcmp("__Host-", ptr, 7))
        co->prefix_host = TRUE;

      break;
    case 6:
      strstore(&co->value, ptr, len);
      break;
    }
  }
  if(fields == 6) {
    /* we got a cookie with blank contents, fix it */
    strstore(&co->value, "", 0);
    fields++;
  }

  if(fields != 7)
    /* we did not find the sufficient number of fields */
    return CURLE_OK;

  /* Reject control octets in the name or value, matching the filtering done
     for cookies set over HTTP. A cookie loaded from a file is later sent in
     request headers, so the same bytes that make a server reject a request
     must not slip in through the file. */
  if(invalid_octets(curlx_str(&co->name), curlx_strlen(&co->name)) ||
     invalid_octets(curlx_str(&co->value), curlx_strlen(&co->value)))
    return CURLE_OK;

  *okay = TRUE;
  return CURLE_OK;
}

/* called with a hostname that is non-zero length */
static bool host_is_ipnum(struct Curl_str *host)
{
  const char *hp = curlx_str(host);
  size_t len = curlx_strlen(host);
  char temp[MAX_IPADR_LEN]; /* the define includes the null terminator */
  if((!ISXDIGIT(hp[0]) && (hp[0] != ':')) ||
     (!ISXDIGIT(hp[len - 1]) && (hp[len - 1] != ':')) ||
     (!ISDIGIT(hp[0]) && !memchr(hp, ':', len)) ||
     (len >= MAX_IPADR_LEN))
    return FALSE;
  curl_msnprintf(temp, sizeof(temp), "%.*s", (int)len, hp);
  return Curl_is_ipaddr(temp);
}

static bool is_public_suffix(struct Curl_easy *data,
                             struct tempcookie *co,
                             const char *domain)
{
#ifdef USE_LIBPSL
  /*
   * Check if the domain is a Public Suffix and if yes, ignore the cookie.
   * 'domain' is NULL when the cookie is loaded from file or
   * CURLOPT_COOKIELIST.
   */
  DEBUGASSERT(data);
  DEBUGASSERT(co);
  DEBUGF(infof(data, "PSL check set-cookie '%.*s' for domain='%.*s' in %s",
               (int)curlx_strlen(&co->name), curlx_str(&co->name),
               (int)curlx_strlen(&co->domain), curlx_str(&co->domain),
               domain ? domain : "[file]"));
  if(!curlx_strlen(&co->domain))
    return FALSE;

  else {
    bool acceptable = FALSE;
    char lcase[256];
    char lcookie[256];
    size_t dlen = domain ? strlen(domain) : 0;
    size_t clen = curlx_strlen(&co->domain);
    const char *codomain = curlx_str(&co->domain);

    /* trim trailing dots */
    if(dlen && (domain[dlen - 1] == '.'))
      dlen--;
    if(clen && (codomain[clen - 1] == '.'))
      clen--;

    if((dlen < sizeof(lcase)) && (clen < sizeof(lcookie))) {
      const psl_ctx_t *psl = Curl_psl_use(data);
      if(psl) {
        /* the PSL check requires lowercase domain name and pattern */
        Curl_strntolower(lcookie, codomain, clen);
        lcookie[clen] = 0;
        if(domain) {
          Curl_strntolower(lcase, domain, dlen);
          lcase[dlen] = 0;
          acceptable = psl_is_cookie_domain_acceptable(psl, lcase, lcookie);

          /* if the cookie is acceptable, but is set for a PSL domain, then it
             cannot be tailmatching */
          if(acceptable && co->tailmatch &&
             (dlen == clen) &&
             curl_strnequal(codomain, domain, dlen) &&
             psl_is_public_suffix(psl, lcookie))
            co->tailmatch = FALSE;
        }
        else {
          bool suffix = psl_is_public_suffix(psl, lcookie);
          acceptable = TRUE;
          if(suffix)
            /* switch off tailmatching when set for a PSL domain */
            co->tailmatch = FALSE;
        }
        Curl_psl_release(data);
      }
      else
        infof(data, "libpsl problem, rejecting cookie for safety");
    }

    if(!acceptable) {
      infof(data, "cookie '%.*s' dropped, domain '%s' must not "
            "set cookies for '%.*s'",
            (int)curlx_strlen(&co->name), curlx_str(&co->name),
            domain ? domain : "[file]", (int)clen, codomain);
      return TRUE;
    }
  }
#else
  (void)data;
  (void)co;
  (void)domain;
  DEBUGF(infof(data, "NO PSL to check set-cookie '%.*s' for domain=%.*s in %s",
               (int)curlx_strlen(&co->name), curlx_str(&co->name),
               (int)curlx_strlen(&co->domain), curlx_str(&co->domain),
               domain ? domain : "[file]"));
#endif
  return FALSE;
}

/* TRUE when the two cookies live in the same partition: both without a
   partition key, or both with the same key */
static bool same_partition(const struct Cookie *a, const struct tempcookie *b)
{
  if(!a->partkey != !b->partkey)
    return FALSE;
  return !a->partkey || curl_strequal(a->partkey, b->partkey);
}

/* returns TRUE when the cookie is accepted, and sets '*replacep' to the
   cookie to replace (or NULL if not replaced) */
static bool cookie_accept(struct Curl_easy *data,
                          const struct tempcookie *co,
                          const struct CookieInfo *ci,
                          const size_t myhash,
                          const int flags,
                          struct Cookie **replacep)
{
  bool replace_old = FALSE;
  struct Curl_llist_node *replace_n = NULL;
  struct Curl_llist_node *n;
  const char *name = curlx_str(&co->name);
  const size_t nlen = curlx_strlen(&co->name);
  const char *domain = curlx_str(&co->domain);
  const size_t dlen = curlx_strlen(&co->domain);
  for(n = Curl_llist_head(&ci->cookielist[myhash]); n; n = Curl_node_next(n)) {
    struct Cookie *clist = Curl_node_elem(n);
    if((clist->name[0] == name[0]) && (nlen == strlen(clist->name)) &&
       !memcmp(clist->name, name, nlen)) {
      /* the names are identical */
      if(clist->secure && !co->secure && !(flags & COOKIE_SECURE) &&
         clist->path && curlx_strlen(&co->path)) {
        bool matching_domains = FALSE;

        if(clist->domain && dlen) {
          if(cookie_tailmatch(clist->domain, strlen(clist->domain),
                              domain, dlen) ||
             cookie_tailmatch(domain, dlen,
                              clist->domain, strlen(clist->domain)))
            /* The existing one is a tail of the new or vice versa */
            matching_domains = TRUE;
        }
        else if(!clist->domain && !dlen)
          matching_domains = TRUE;

        if(matching_domains && /* the domains were identical */
           same_partition(clist, co)) { /* the same partition */
          size_t cllen;
          const char *sep = NULL;

          /*
           * A non-secure cookie may not overlay an existing secure cookie.
           * For an existing cookie "a" with path "/login", refuse a new
           * cookie "a" with for example path "/login/en", while the path
           * "/loginhelper" is ok.
           */

          DEBUGASSERT(clist->path[0]);
          if(clist->path[0])
            sep = strchr(clist->path + 1, '/');
          if(sep)
            cllen = sep - clist->path;
          else
            cllen = strlen(clist->path);

          if((cllen <= curlx_strlen(&co->path)) &&
             !strncmp(clist->path, curlx_str(&co->path), cllen)) {
            infof(data, "cookie '%s' for domain '%.*s' dropped, would "
                  "overlay an existing cookie", clist->name,
                  (int)dlen, domain);
            return FALSE;
          }
        }
      }

      if(!replace_n) {
        if(clist->domain && (dlen == strlen(clist->domain))) {
          if((!dlen || curl_strnequal(clist->domain, domain, dlen)) &&
             (clist->tailmatch == co->tailmatch))
            /* The domains are identical */
            replace_old = TRUE;
        }
        else if(!clist->domain && !dlen)
          replace_old = TRUE;

        if(replace_old) {
          /* the domains were identical */
          const char *path = curlx_str(&co->path);
          const size_t plen = curlx_strlen(&co->path);

          if(clist->path && plen &&
             ((strlen(clist->path) != plen) ||
              memcmp(clist->path, path, plen)))
            replace_old = FALSE;
          else if(!clist->path || !plen)
            replace_old = FALSE;
          /* cookies in different partitions live side by side */
          else if(!same_partition(clist, co))
            replace_old = FALSE;
          else if(!(flags & COOKIE_LIVE) && clist->livecookie) {
            /*
             * The already present cookie is "live", which means it was set
             * from a header, while the new one was read from a file and thus
             * is not "live". "live" cookies are preferred so the new cookie
             * is freed.
             */
            return FALSE;
          }
          else
            replace_n = n;
        }
      }
    }
  }
  *replacep = replace_n ? Curl_node_elem(replace_n) : NULL;
  return TRUE;
}

static struct Cookie *cookiedup(struct tempcookie *co)
{
  struct Cookie *c;
  size_t len = curlx_strlen(&co->name) +
    curlx_strlen(&co->value) +
    curlx_strlen(&co->domain) +
    curlx_strlen(&co->path) + 4; /* one null terminator each */
  size_t klen = co->partkey ? strlen(co->partkey) + 1 : 0;
  char *area;
  const char *p;

  c = curlx_calloc(1, sizeof(struct Cookie) + len + klen);
  if(!c)
    return NULL;
  c->expires = co->expires;
  c->samesite = co->samesite;
  c->tailmatch = co->tailmatch;
  c->secure = co->secure;
  c->httponly = co->httponly;
  c->prefix_secure = co->prefix_secure;
  c->prefix_host = co->prefix_host;

  area = c->buf;

  /* copy the name */
  memcpy(area, curlx_str(&co->name), curlx_strlen(&co->name));
  area[curlx_strlen(&co->name)] = 0;
  c->name = area;

  /* copy the value */
  area += curlx_strlen(&co->name) + 1;
  memcpy(area, curlx_str(&co->value), curlx_strlen(&co->value));
  area[curlx_strlen(&co->value)] = 0;
  c->value = area;

  /* copy the domain */
  area += curlx_strlen(&co->value) + 1;
  p = curlx_str(&co->domain);
  memcpy(area, p ? p : "", curlx_strlen(&co->domain));
  area[curlx_strlen(&co->domain)] = 0;
  c->domain = area;

  /* copy the path */
  area += curlx_strlen(&co->domain) + 1;
  p = curlx_str(&co->path);
  memcpy(area, p ? p : "", curlx_strlen(&co->path));
  area[curlx_strlen(&co->path)] = 0;
  c->path = area;

  /* copy the partition key */
  if(co->partkey) {
    area += curlx_strlen(&co->path) + 1;
    memcpy(area, co->partkey, klen);
    c->partkey = area;
  }

  return c;
}

/*
 * Curl_cookie_add
 *
 * Add a single cookie line to the cookie keeping object. Be aware that
 * sometimes we get an IP-only hostname, and that might also be a numerical
 * IPv6 address.
 *
 */
CURLcode Curl_cookie_add(struct Curl_easy *data,
                         struct CookieInfo *ci,
                         const char *lineptr, /* first character of the line */
                         const char *domain,  /* default domain */
                         const char *path,    /* full path used when this
                                                 cookie is set, used to get
                                                 default path for the cookie
                                                 unless set */
                         const int flags)
{
  struct tempcookie cookie;
  struct Cookie *real;
  struct Cookie *replace = NULL;
  size_t myhash;
  CURLcode result;
  unsigned int replacetime = 0;
  bool okay;
  bool iponly;
  const char *site = cookie_site(data);

  DEBUGASSERT(data);
  DEBUGASSERT(MAX_SET_COOKIE_AMOUNT <= 255); /* counter is an unsigned char */
  if(data->req.setcookies >= MAX_SET_COOKIE_AMOUNT)
    return CURLE_OK; /* silently ignore */

  memset(&cookie, 0, sizeof(cookie));

  if(flags & COOKIE_HTTPHEADER) {
    cookie_clear_pending(ci);
    result = parse_cookie_header(data, &cookie, &okay,
                                 lineptr, domain, path,
                                 flags & COOKIE_SECURE);
  }
  else if(checkprefix("#curl:", lineptr))
    /* attributes for the cookie on the next line */
    return cookie_parse_attrline(ci, lineptr + 6);
  else {
    result = parse_netscape(&cookie, ci, &okay, lineptr,
                            flags & COOKIE_SECURE);
    if(!result && okay)
      cookie_apply_pending(ci, &cookie);
    else
      cookie_clear_pending(ci);
  }

  if(result || !okay)
    goto out;

  if(cookie.prefix_secure && !cookie.secure)
    /* The __Secure- prefix only requires that the cookie be set secure */
    goto out;

  /* The SameSite and Partitioned rules only apply when the application
     tells libcurl which site the request is made for. Without a site,
     cookies are stored and sent exactly as before these attributes were
     understood. */
  if(site) {
    ci->attrs_used = TRUE;
    if((cookie.samesite == COOKIE_SAMESITE_NONE) && !cookie.secure) {
      /* RFC 6265bis 5.6 step 16 */
      infof(data, "cookie '%.*s' dropped, SameSite=None requires Secure",
            (int)curlx_strlen(&cookie.name), curlx_str(&cookie.name));
      goto out;
    }
    if(cookie.partitioned && !cookie.secure) {
      infof(data, "cookie '%.*s' dropped, Partitioned requires Secure",
            (int)curlx_strlen(&cookie.name), curlx_str(&cookie.name));
      goto out;
    }
  }

  if((flags & COOKIE_HTTPHEADER) && domain) {
    /* set by a server response, evaluate the request context */
    const bool secure_xfer = Curl_xfer_is_secure(data);
    if(site && (cookie.samesite != COOKIE_SAMESITE_NONE) &&
       !data->set.cookie_navigation &&
       !cookie_same_site(site, domain, secure_xfer)) {
      /* RFC 6265bis 5.6 step 17: not storable from a cross-site request */
      infof(data, "cookie '%.*s' dropped, SameSite cookie set in "
            "cross-site request",
            (int)curlx_strlen(&cookie.name), curlx_str(&cookie.name));
      goto out;
    }
    if(cookie.partitioned) {
      /* A Partitioned cookie gets the partition key of the request. Without
         a site, it belongs to its own site: it is only sent in requests made
         for the site that set it. */
      cookie.partkey = site ?
        cookie_partition_key(data, site, domain, secure_xfer) :
        cookie_host_key(curlx_str(&cookie.domain),
                        curlx_strlen(&cookie.domain), secure_xfer);
      if(!cookie.partkey) {
        result = CURLE_OUT_OF_MEMORY;
        goto out;
      }
    }
  }

  iponly = curlx_strlen(&cookie.domain) ? host_is_ipnum(&cookie.domain) :
    FALSE;

  if(!iponly && !(flags & COOKIE_NOPSL) &&
     is_public_suffix(data, &cookie, domain))
    goto out;

  if(cookie.prefix_host) {
    /*
     * The __Host- prefix requires the cookie to be secure, have a "/" path
     * and not have a domain set.
     */
    if(cookie.secure && curlx_strlen(&cookie.path) &&
       curlx_str_cmp(&cookie.path, "/") && !cookie.tailmatch)
      ;
    else
      goto out;
  }

  if(!ci->running &&                /* read from a file */
     (flags & COOKIE_NOSESSION) &&  /* clean session cookies */
     !cookie.expires)               /* this is a session cookie */
    goto out;

  /*
   * Now we have parsed the incoming line, we must now check if this supersedes
   * an already existing cookie, which it may if the previous have the same
   * domain and path as this.
   */
  if(ci->running)
    remove_expired(ci);

  myhash = iponly ? 0 : cookiehash(&cookie.domain);
  if(!cookie_accept(data, &cookie, ci, myhash, flags |
                    (ci->running ? COOKIE_LIVE : 0), &replace))
    goto out;

  /* clone the temp cookie into a real one */
  real = cookiedup(&cookie);
  if(!real) {
    result = CURLE_OUT_OF_MEMORY;
    goto out;
  }

  if(replace) {
    replacetime = replace->creationtime;
    Curl_node_remove(&replace->node);
    curlx_free(replace);
  }

  real->livecookie = ci->running || (flags & COOKIE_LIVE);

  /* use the time from the cookie this replaces, or get a new one */
  real->creationtime = replacetime ? replacetime : ++ci->lastct;

  /* add this cookie to the list */
  Curl_llist_append(&ci->cookielist[myhash], real, &real->node);

  if(ci->running)
    /* Only show this when NOT reading the cookies from a file */
    infof(data, "%s cookie %s=\"%s\" for domain %s, path %s, "
          "expire %" FMT_OFF_T,
          replacetime ? "Replaced" : "Added", real->name, real->value,
          real->domain, real->path, real->expires);

  if(!replacetime)
    ci->numcookies++; /* one more cookie in the jar */

  /*
   * Now that we have added a new cookie to the jar, update the expiration
   * tracker in case it is the next one to expire.
   */
  if(cookie.expires && (cookie.expires < ci->next_expiration))
    ci->next_expiration = cookie.expires;

  if(flags & COOKIE_HTTPHEADER)
    data->req.setcookies++;

out:
  curlx_free(cookie.partkey);
  return result;
}

/*
 * Curl_cookie_init()
 *
 * Inits a cookie struct to read data from a local file. This is always
 * called before any cookies are set. File may be NULL in which case only the
 * struct is initialized. Is file is "-" then STDIN is read.
 *
 * Note that 'data' might be called as NULL pointer. If data is NULL, 'file'
 * will be ignored.
 *
 * Returns NULL on out of memory.
 */
struct CookieInfo *Curl_cookie_init(void)
{
  int i;
  struct CookieInfo *ci = curlx_calloc(1, sizeof(struct CookieInfo));
  if(!ci)
    return NULL;

  /* This does not use the destructor callback since we want to add
     and remove to lists while keeping the cookie struct intact */
  for(i = 0; i < COOKIE_HASH_SIZE; i++)
    Curl_llist_init(&ci->cookielist[i], NULL);
  /*
   * Initialize the next_expiration time to signal that we do not have enough
   * information yet.
   */
  ci->next_expiration = CURL_OFF_T_MAX;

  return ci;
}

/*
 * cookie_load()
 *
 * Reads cookies from a local file. This is always called before any cookies
 * are set. If file is "-" then STDIN is read.
 *
 * If 'flags' has the COOKIE_NOSESSION bit set, discard all "session cookies"
 * read from file.
 */
static CURLcode cookie_load(struct Curl_easy *data, const char *file,
                            struct CookieInfo *ci, int flags)
{
  FILE *handle = NULL;
  CURLcode result = CURLE_OK;
  FILE *fp = NULL;
  DEBUGASSERT(ci);
  DEBUGASSERT(data);
  DEBUGASSERT(file);

  ci->running = FALSE; /* this is not running, this is init */

  if(file && *file) {
    if(!strcmp(file, "-"))
      fp = stdin;
    else {
      fp = curlx_fopen(file, "rb");
      if(!fp)
        infof(data, "WARNING: failed to open cookie file \"%s\"", file);
      else {
        curlx_struct_stat stat;
        if((curlx_fstat(fileno(fp), &stat) != -1) && S_ISDIR(stat.st_mode)) {
          curlx_fclose(fp);
          fp = NULL;
          infof(data, "WARNING: cookie filename points to a directory: \"%s\"",
                file);
        }
        else
          handle = fp;
      }
    }
  }

  if(fp) {
    struct dynbuf buf;
    bool eof = FALSE;
    /* get_netscape_format() uses curl_maprintf(), which returns at most
       DYN_APRINTF - 1 bytes. cookie_output() adds a newline (CRLF on Windows),
       and this dynbuf needs one more byte for its null-terminator. This is a
       cap, not an allocation. */
    curlx_dyn_init(&buf, DYN_APRINTF + 2);
    do {
      result = Curl_get_line(&buf, fp, &eof);
      if(!result) {
        const char *lineptr = curlx_dyn_ptr(&buf);
        bool headerline = FALSE;
        if(checkprefix("Set-Cookie:", lineptr)) {
          /* This is a cookie line, get it! */
          lineptr += 11;
          headerline = TRUE;
          curlx_str_passblanks(&lineptr);
        }

        result = Curl_cookie_add(data, ci, lineptr, NULL, NULL,
                                 (headerline ? COOKIE_HTTPHEADER : 0) |
                                 COOKIE_SECURE |
                                 (flags & (COOKIE_NOPSL | COOKIE_NOSESSION)));
        /* Ignore individual cookie problems unless we ran out of memory */
        if(result != CURLE_OUT_OF_MEMORY)
          result = CURLE_OK;
      }
    } while(!result && !eof);
    curlx_dyn_free(&buf); /* free the line buffer */

    /*
     * Remove expired cookies from the hash. We must make sure to run this
     * after reading the file, and not on every cookie.
     */
    remove_expired(ci);

    if(handle)
      curlx_fclose(handle);
  }
  data->state.cookie_engine = TRUE;
  ci->running = TRUE; /* now, we are running */

  return result;
}

/*
 * Load cookies from all given cookie files (CURLOPT_COOKIEFILE).
 */
CURLcode Curl_cookie_loadfiles(struct Curl_easy *data,
                               int flags)
{
  CURLcode result = CURLE_OK;
  struct curl_slist *list = data->state.cookielist;
  if(list) {
    Curl_share_lock(data, CURL_LOCK_DATA_COOKIE, CURL_LOCK_ACCESS_SINGLE);
    if(!data->cookies)
      data->cookies = Curl_cookie_init();
    if(!data->cookies)
      result = CURLE_OUT_OF_MEMORY;
    else {
      data->state.cookie_engine = TRUE;
      while(list) {
        result = cookie_load(data, list->data, data->cookies, flags);
        if(result)
          break;
        list = list->next;
      }
    }
    Curl_share_unlock(data, CURL_LOCK_DATA_COOKIE);
  }
  return result;
}

/*
 * cookie_sort
 *
 * Helper function to sort cookies such that the longest path gets before the
 * shorter path. Path, domain and name lengths are considered in that order,
 * with the creationtime as the tiebreaker. The creationtime is guaranteed to
 * be unique per cookie, so we know we will get an ordering at that point.
 */
static int cookie_sort(const void *p1, const void *p2)
{
  const struct Cookie *c1 = *(const struct Cookie * const *)p1;
  const struct Cookie *c2 = *(const struct Cookie * const *)p2;
  size_t l1, l2;

  /* 1 - compare cookie path lengths */
  l1 = c1->path ? strlen(c1->path) : 0;
  l2 = c2->path ? strlen(c2->path) : 0;

  if(l1 != l2)
    return (l2 > l1) ? 1 : -1; /* avoid size_t <=> int conversions */

  /* 2 - compare cookie domain lengths */
  l1 = c1->domain ? strlen(c1->domain) : 0;
  l2 = c2->domain ? strlen(c2->domain) : 0;

  if(l1 != l2)
    return (l2 > l1) ? 1 : -1; /* avoid size_t <=> int conversions */

  /* 3 - compare cookie name lengths */
  l1 = c1->name ? strlen(c1->name) : 0;
  l2 = c2->name ? strlen(c2->name) : 0;

  if(l1 != l2)
    return (l2 > l1) ? 1 : -1;

  /* 4 - compare cookie creation time */
  return (c2->creationtime > c1->creationtime) ? 1 : -1;
}

/*
 * cookie_sort_ct
 *
 * Helper function to sort cookies according to creation time.
 */
static int cookie_sort_ct(const void *p1, const void *p2)
{
  const struct Cookie *c1 = *(const struct Cookie * const *)p1;
  const struct Cookie *c2 = *(const struct Cookie * const *)p2;

  return (c2->creationtime > c1->creationtime) ? 1 : -1;
}

bool Curl_secure_context(struct Curl_easy *data, const char *host,
                         const size_t hlen)
{
  return Curl_xfer_is_secure(data) ||
    (!data->info.used_proxy &&
     (((hlen == 9) && curl_strnequal("localhost", host, 9)) ||
      ((hlen == 9) && !memcmp(host, "127.0.0.1", 9)) ||
      ((hlen == 3) && !memcmp(host, "::1", 3))));
}

/*
 * Curl_cookie_getlist
 *
 * For a given host and path, return a linked list of cookies that the client
 * should send to the server if used now.
 *
 * This MUST be a read-only operation, do NOT update the cookie list in this
 * function. For example. this function must not expire old cookies, just
 * avoid them.
 *
 * It shall only return cookies that have not expired.
 *
 * 'okay' is TRUE when there is a list returned.
 */
CURLcode Curl_cookie_getlist(struct Curl_easy *data,
                             bool *okay,
                             const char *hostp,
                             struct Curl_llist *list)
{
  size_t matches = 0;
  bool is_ip = FALSE;
  size_t myhash = 0;
  struct Curl_llist_node *n;
  bool secure;
  const struct CookieInfo *ci = data->cookies;
  const char *path = data->state.up.path;
  const char *site = cookie_site(data);
  char *partkey = NULL;   /* the partition of this request */
  bool same_site = TRUE;  /* Strict cookies may be sent */
  bool lax_ok = TRUE;     /* Lax and Default cookies may be sent */
  CURLcode result = CURLE_OK;
  struct Curl_str host;
  curl_off_t now;
  *okay = FALSE;

  Curl_llist_init(list, NULL);

  curlx_str_assign(&host, hostp, strlen(hostp));
  secure = Curl_secure_context(data, hostp, curlx_strlen(&host));
  if(!host_is_ipnum(&host))
    myhash = cookiehash(&host);
  else
    is_ip = TRUE;

  if(!ci || !Curl_llist_count(&ci->cookielist[myhash]))
    return CURLE_OK; /* no cookie struct or no cookies in the struct */

  if(site) {
    const bool secure_xfer = Curl_xfer_is_secure(data);
    /* RFC 6265bis 5.8.3 step 1: Lax cookies are also sent in a cross-site
       navigation using a safe method */
    same_site = cookie_same_site(site, hostp, secure_xfer);
    lax_ok = same_site ||
      (data->set.cookie_navigation && cookie_safe_method(data));
    partkey = cookie_partition_key(data, site, hostp, secure_xfer);
    if(!partkey)
      return CURLE_OUT_OF_MEMORY;
  }

  now = (curl_off_t)time(NULL);

  for(n = Curl_llist_head(&ci->cookielist[myhash]); n; n = Curl_node_next(n)) {
    struct Cookie *co = Curl_node_elem(n);

    if(co->expires && (co->expires < now))
      continue;

    if(site) {
      /* evaluate SameSite in the context of the request */
      if(co->samesite == COOKIE_SAMESITE_STRICT) {
        if(!same_site)
          continue;
      }
      else if((co->samesite != COOKIE_SAMESITE_NONE) && !lax_ok)
        continue;
      /* cookies stored without a site may lack the Secure these need */
      if(((co->samesite == COOKIE_SAMESITE_NONE) || co->partkey) &&
         !co->secure)
        continue;
      /* a Partitioned cookie is only sent back in its own partition */
      if(co->partkey && !curl_strequal(co->partkey, partkey))
        continue;
    }

    /* if the cookie requires we are secure we must only continue if we are! */
    if(co->secure ? secure : TRUE) {

      /* now check if the domain is correct */
      if(!co->domain[0] ||
         (co->tailmatch && !is_ip &&
          cookie_tailmatch(co->domain, strlen(co->domain),
                           curlx_str(&host), curlx_strlen(&host))) ||
         ((!co->tailmatch || is_ip) && curl_strequal(hostp, co->domain))) {
        /*
         * the right part of the host matches the domain stuff in the
         * cookie data
         */

        /*
         * now check the left part of the path with the cookies path
         * requirement
         */
        if(!co->path || pathmatch(co->path, path)) {

          /*
           * This is a match and we add it to the return-linked-list
           */
          Curl_llist_append(list, co, &co->getnode);
          matches++;
          if(matches >= MAX_COOKIE_SEND_AMOUNT) {
            infof(data, "Included max number of cookies (%zu) in request!",
                  matches);
            break;
          }
        }
      }
    }
  }

  if(matches > 1) {
#define NUM_ON_STACK 16

    /*
     * Now we need to make sure that if there is a name appearing more than
     * once, the longest specified path version comes first. To make this the
     * swiftest way, we sort them all based on path length.
     */
    struct Cookie **array;
    struct Cookie *arrbuf[NUM_ON_STACK];
    size_t i;

    if(matches > NUM_ON_STACK) {
      /* alloc an array and store all cookie pointers */
      array = curlx_malloc(sizeof(struct Cookie *) * matches);
      if(!array) {
        result = CURLE_OUT_OF_MEMORY;
        goto fail;
      }
    }
    else
      array = arrbuf;

    n = Curl_llist_head(list);

    for(i = 0; n; n = Curl_node_next(n))
      array[i++] = Curl_node_elem(n);

    /* now sort the cookie pointers in path length order */
    qsort(array, matches, sizeof(struct Cookie *), cookie_sort);

    /* remake the linked list order according to the new order */
    Curl_llist_destroy(list, NULL);

    for(i = 0; i < matches; i++)
      Curl_llist_append(list, array[i], &array[i]->getnode);

    if(array != arrbuf)
      curlx_free(array); /* remove the temporary data again */
  }

  curlx_free(partkey);
  *okay = TRUE;
  return CURLE_OK; /* success */

fail:
  /* failure, clear up the allocated chain and return NULL */
  curlx_free(partkey);
  Curl_llist_destroy(list, NULL);
  return result; /* error */
}

/*
 * Curl_cookie_clearall
 *
 * Clear all existing cookies and reset the counter.
 */
void Curl_cookie_clearall(struct CookieInfo *ci)
{
  if(ci) {
    unsigned int i;
    for(i = 0; i < COOKIE_HASH_SIZE; i++) {
      struct Curl_llist_node *n;
      for(n = Curl_llist_head(&ci->cookielist[i]); n;) {
        struct Cookie *c = Curl_node_elem(n);
        struct Curl_llist_node *e = Curl_node_next(n);
        Curl_node_remove(n);
        curlx_free(c);
        n = e;
      }
    }
    ci->numcookies = 0;
    cookie_clear_pending(ci);
  }
}

/*
 * Curl_cookie_clearsess
 *
 * Free all session cookies in the cookies list.
 */
void Curl_cookie_clearsess(struct CookieInfo *ci)
{
  unsigned int i;

  if(!ci)
    return;

  for(i = 0; i < COOKIE_HASH_SIZE; i++) {
    struct Curl_llist_node *n = Curl_llist_head(&ci->cookielist[i]);
    struct Curl_llist_node *e = NULL;

    for(; n; n = e) {
      struct Cookie *curr = Curl_node_elem(n);
      e = Curl_node_next(n); /* in case the node is removed, get it early */
      if(!curr->expires) {
        Curl_node_remove(n);
        curlx_free(curr);
        ci->numcookies--;
      }
    }
  }
}

/*
 * Curl_cookie_cleanup()
 *
 * Free a "cookie object" previous created with Curl_cookie_init().
 */
void Curl_cookie_cleanup(struct CookieInfo *ci)
{
  if(ci) {
    Curl_cookie_clearall(ci);
    curlx_free(ci); /* free the base struct as well */
  }
}

/*
 * get_netscape_format()
 *
 * Formats a string for Netscape output file, w/o a newline at the end.
 * Function returns a char * to a formatted line. The caller is responsible
 * for freeing the returned pointer.
 */
static char *get_netscape_format(const struct Cookie *co)
{
  return curl_maprintf(
    "%s"               /* httponly preamble */
    "%s%s\t"           /* domain */
    "%s\t"             /* tailmatch */
    "%s\t"             /* path */
    "%s\t"             /* secure */
    "%" FMT_OFF_T "\t" /* expires */
    "%s\t"             /* name */
    "%s",              /* value */
    co->httponly ? "#HttpOnly_" : "",
    /*
     * Make sure all domains are prefixed with a dot if they allow
     * tailmatching. This is Mozilla-style.
     */
    (co->tailmatch && co->domain && co->domain[0] != '.') ? "." : "",
    co->domain ? co->domain : "unknown",
    co->tailmatch ? "TRUE" : "FALSE",
    co->path ? co->path : "/",
    co->secure ? "TRUE" : "FALSE",
    co->expires,
    co->name,
    co->value ? co->value : "");
}

/*
 * get_attrs_format()
 *
 * Formats the "#curl:" comment line that precedes a cookie in the file and
 * holds the SameSite and Partitioned attributes, which the Netscape format
 * has no fields for. Readers that do not know the line treat it as a
 * comment. Returns NULL when the cookie has none of the attributes.
 */
static char *get_attrs_format(const struct Cookie *co, bool *pnomem)
{
  const char *samesite = NULL;
  *pnomem = FALSE;
  switch(co->samesite) {
  case COOKIE_SAMESITE_STRICT:
    samesite = "Strict";
    break;
  case COOKIE_SAMESITE_NONE:
    samesite = "None";
    break;
  default:
    /* Lax is what a cookie without the attribute gets, say nothing */
    break;
  }
  if(!samesite && !co->partkey)
    return NULL;
  else {
    char *line = curl_maprintf("#curl: %s%s%s%s%s",
                               samesite ? "SameSite=" : "",
                               samesite ? samesite : "",
                               (samesite && co->partkey) ? "; " : "",
                               co->partkey ? "Partitioned=" : "",
                               co->partkey ? co->partkey : "");
    if(!line)
      *pnomem = TRUE;
    return line;
  }
}

/*
 * cookie_output()
 *
 * Writes all internally known cookies to the specified file. Specify
 * "-" as filename to write to stdout.
 *
 * The function returns non-zero on write failure.
 */
static CURLcode cookie_output(struct Curl_easy *data,
                              struct CookieInfo *ci,
                              const char *filename)
{
  FILE *out = NULL;
  bool use_stdout = FALSE;
  char *tempstore = NULL;
  CURLcode result = CURLE_OK;

  if(!ci)
    /* no cookie engine alive */
    return CURLE_OK;

  /* at first, remove expired cookies */
  remove_expired(ci);

  if(!strcmp("-", filename)) {
    /* use stdout */
    out = stdout;
    use_stdout = TRUE;
  }
  else {
    result = Curl_fopen(data, filename, &out, &tempstore);
    if(result)
      goto error;
  }

  if(fputs("# Netscape HTTP Cookie File\n"
           "# https://curl.se/docs/http-cookies.html\n"
           "# This file was generated by libcurl! Edit at your own risk.\n\n",
           out) == EOF) {
    result = CURLE_WRITE_ERROR;
    goto error;
  }

  if(ci->numcookies) {
    unsigned int i;
    size_t nvalid = 0;
    struct Cookie **array;
    struct Curl_llist_node *n;

    array = curlx_calloc(1, sizeof(struct Cookie *) * ci->numcookies);
    if(!array) {
      result = CURLE_OUT_OF_MEMORY;
      goto error;
    }

    /* only sort the cookies with a domain property */
    for(i = 0; i < COOKIE_HASH_SIZE; i++) {
      for(n = Curl_llist_head(&ci->cookielist[i]); n; n = Curl_node_next(n)) {
        struct Cookie *co = Curl_node_elem(n);
        if(!co->domain || !co->domain[0])
          continue;
        array[nvalid++] = co;
      }
    }

    qsort(array, nvalid, sizeof(struct Cookie *), cookie_sort_ct);

    for(i = 0; i < nvalid; i++) {
      bool nomem = FALSE;
      char *attrs = ci->attrs_used ? get_attrs_format(array[i], &nomem) :
        NULL;
      char *format_ptr = nomem ? NULL : get_netscape_format(array[i]);
      if(!format_ptr) {
        curlx_free(attrs);
        curlx_free(array);
        result = CURLE_OUT_OF_MEMORY;
        goto error;
      }
      if((attrs && curl_mfprintf(out, "%s\n", attrs) < 0) ||
         curl_mfprintf(out, "%s\n", format_ptr) < 0) {
        curlx_free(attrs);
        curlx_free(format_ptr);
        curlx_free(array);
        result = CURLE_WRITE_ERROR;
        goto error;
      }
      curlx_free(attrs);
      curlx_free(format_ptr);
    }

    curlx_free(array);
  }

  /* Catch buffered and earlier write errors before publishing the jar. */
  if(fflush(out) || ferror(out)) {
    result = CURLE_WRITE_ERROR;
    goto error;
  }

  if(!use_stdout) {
    int close_result = curlx_fclose(out);
    out = NULL;
    if(close_result) {
      result = CURLE_WRITE_ERROR;
      goto error;
    }
    if(tempstore && curlx_rename(tempstore, filename)) {
      result = CURLE_WRITE_ERROR;
      goto error;
    }
  }

  /*
   * If we reach here we have successfully written a cookie file so there is
   * no need to inspect the error, any error case should have jumped into the
   * error block below.
   */
  curlx_free(tempstore);
  return CURLE_OK;

error:
  if(out && !use_stdout)
    curlx_fclose(out);
  if(tempstore) {
    unlink(tempstore);
    curlx_free(tempstore);
  }
  return result;
}

/* keep this function read-only, do not modify the source list */

static struct curl_slist *cookie_list(const struct Curl_easy *data)
{
  struct curl_slist *list = NULL;
  struct curl_slist *beg;
  struct curl_slist **tail = &list;
  unsigned int i;
  struct Curl_llist_node *n;
  curl_off_t now;

  if(!data->cookies || (data->cookies->numcookies == 0))
    return NULL;

  now = (curl_off_t)time(NULL);

  for(i = 0; i < COOKIE_HASH_SIZE; i++) {
    for(n = Curl_llist_head(&data->cookies->cookielist[i]); n;
        n = Curl_node_next(n)) {
      struct Cookie *c = Curl_node_elem(n);
      char *line;
      if((c->expires && (c->expires < now)) || !c->domain || !c->domain[0])
        continue;
      line = get_netscape_format(c);
      if(!line) {
        curl_slist_free_all(list);
        return NULL;
      }
      beg = Curl_slist_append_nodup(NULL, line);
      if(!beg) {
        curlx_free(line);
        curl_slist_free_all(list);
        return NULL;
      }
      *tail = beg;
      tail = &beg->next;
    }
  }

  return list;
}

struct curl_slist *Curl_cookie_list(struct Curl_easy *data)
{
  struct curl_slist *list;
  Curl_share_lock(data, CURL_LOCK_DATA_COOKIE, CURL_LOCK_ACCESS_SINGLE);
  list = cookie_list(data);
  Curl_share_unlock(data, CURL_LOCK_DATA_COOKIE);
  return list;
}

void Curl_flush_cookies(struct Curl_easy *data, bool cleanup)
{
  Curl_share_lock(data, CURL_LOCK_DATA_COOKIE, CURL_LOCK_ACCESS_SINGLE);
  /* only save the cookie file if a transfer was started (cookies->running is
     set), as otherwise the cookies were not completely initialized and there
     might be cookie files that were not loaded so saving the file is the
     wrong thing. */
  if(data->cookies) {
    const char *cookiejar = CURL_EASY_STR(data, STRING_COOKIEJAR);
    if(cookiejar && data->cookies->running) {
      /* if we have a destination file for all the cookies to get dumped to */
      CURLcode result = cookie_output(data, data->cookies, cookiejar);
      if(result)
        infof(data, "WARNING: failed to save cookies in %s: %s",
              cookiejar, curl_easy_strerror(result));
    }

    if(cleanup && (!data->share || (data->cookies != data->share->cookies))) {
      Curl_cookie_cleanup(data->cookies);
      data->cookies = NULL;
    }
  }
  Curl_share_unlock(data, CURL_LOCK_DATA_COOKIE);
}

void Curl_cookie_run(struct Curl_easy *data)
{
  Curl_share_lock(data, CURL_LOCK_DATA_COOKIE, CURL_LOCK_ACCESS_SINGLE);
  if(data->cookies)
    data->cookies->running = TRUE;
  Curl_share_unlock(data, CURL_LOCK_DATA_COOKIE);
}

#endif /* CURL_DISABLE_HTTP || CURL_DISABLE_COOKIES */
