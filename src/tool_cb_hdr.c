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
#include "tool_doswin.h"
#include "tool_msgs.h"
#include "tool_cb_hdr.h"
#include "tool_cb_wrt.h"
#include "tool_operate.h"
#include "tool_libinfo.h"

#if defined(HAVE_LANGINFO_H) && defined(HAVE_NL_LANGINFO)
#include <langinfo.h>
#endif

#ifdef _WIN32
#define BOLD    "\x1b[1m"
#define BOLDOFF "\x1b[22m"
#else
#define BOLD    "\x1b[1m"
/* Switch off bold by setting "all attributes off" since the explicit
   bold-off code (21) is not supported everywhere - like in the mac
   Terminal. */
#define BOLDOFF "\x1b[0m"
/* OSC 8 hyperlink escape sequence */
#define LINK    "\x1b]8;;"
#define LINKST  "\x1b\\"
#define LINKOFF LINK LINKST
#endif

#ifdef LINK
/*
 * Treat the Location: header specially, by writing a special escape
 * sequence that adds a hyperlink to the displayed text. This makes
 * the absolute URL of the redirect clickable in supported terminals,
 * which could not happen otherwise for relative URLs. The Location:
 * header is supposed to always be absolute so this theoretically
 * should not be needed but the real world returns plenty of relative
 * URLs here.
 */
static void write_linked_location(CURL *curl, const char *location,
                                  size_t loclen, FILE *stream)
{
  /* This would so simple if CURLINFO_REDIRECT_URL were available here */
  CURLU *u = NULL;
  char *copyloc = NULL, *scheme = NULL, *finalurl = NULL;
  const char *loc = location, *locurl = NULL;
  size_t llen = loclen;
  int space_skipped = 0;
  const char *vver = getenv("VTE_VERSION");

  if(vver) {
    curl_off_t num;
    if(curlx_str_number(&vver, &num, CURL_OFF_T_MAX) ||
       /* Skip formatting for old versions of VTE <= 0.48.1 (Mar 2017) since
          some of those versions have formatting bugs. (#10428) */
       (num <= 4801))
      goto locout;
  }

  /* Strip leading whitespace of the redirect URL */
  while(llen && (*loc == ' ' || *loc == '\t')) {
    ++loc;
    --llen;
    ++space_skipped;
  }

  /* Strip the trailing end-of-line characters, normally "\r\n" */
  while(llen && (loc[llen - 1] == '\n' || loc[llen - 1] == '\r'))
    --llen;

  /* CURLU makes it easy to handle the relative URL case */
  u = curl_url();
  if(!u)
    goto locout;

  /* Create a null-terminated and whitespace-stripped copy of Location: */
  copyloc = curlx_memdup0(loc, llen);
  if(!copyloc)
    goto locout;

  /* The original URL to use as a base for a relative redirect URL */
  if(curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &locurl))
    goto locout;
  if(curl_url_set(u, CURLUPART_URL, locurl, 0))
    goto locout;

  /* Redirected location. This can be either absolute or relative. */
  if(curl_url_set(u, CURLUPART_URL, copyloc, 0))
    goto locout;

  if(curl_url_get(u, CURLUPART_URL, &finalurl, CURLU_NO_DEFAULT_PORT))
    goto locout;

  if(curl_url_get(u, CURLUPART_SCHEME, &scheme, 0))
    goto locout;

  if(!strcmp("http", scheme) ||
     !strcmp("https", scheme) ||
     !strcmp("ftp", scheme) ||
     !strcmp("ftps", scheme)) {
    curl_mfprintf(stream, "%.*s" LINK "%s" LINKST "%.*s" LINKOFF,
                  space_skipped, location,
                  finalurl,
                  (int)loclen - space_skipped, loc);
    goto locdone;
  }

  /* Not a "safe" URL: do not linkify it */

locout:
  /* Write the normal output in case of error or unsafe */
  fwrite(location, loclen, 1, stream);

locdone:
  if(u) {
    curl_free(finalurl);
    curl_free(scheme);
    curl_url_cleanup(u);
    curlx_free(copyloc);
  }
}
#endif /* LINK */

/*
 * Turns the name at 'p' within the allocated 'copy' into a filename that is
 * safe to use: without path and without trailing newline. Takes ownership of
 * 'copy' and returns an ALLOCATED data buffer, or NULL if no name is left.
 */
static char *safe_filename(char *copy, char *p)
{
  char *q;

  /* if the filename contains a path, only use filename portion */
  q = strrchr(p, '/');
  if(q)
    p = q + 1;

  /* If the filename contains a backslash, only use filename portion. The idea
     is that even systems that do not handle backslashes as path separators
     probably want the path removed for convenience. */
  q = strrchr(p, '\\');
  if(q)
    p = q + 1;

  /* make sure the filename does not end in \r or \n */
  q = strchr(p, '\r');
  if(q)
    *q = '\0';

  q = strchr(p, '\n');
  if(q)
    *q = '\0';

  if(copy != p)
    memmove(copy, p, strlen(p) + 1);

#if defined(_WIN32) || defined(MSDOS)
  {
    char *sanitized;
    SANITIZEcode sc = sanitize_file_name(&sanitized, copy, 0);
    curlx_safefree(copy);
    if(sc)
      return NULL;
    copy = sanitized;
  }
#endif /* _WIN32 || MSDOS */

  /* an empty filename, "." or ".." is no filename */
  if(!*copy || !strcmp(copy, ".") || !strcmp(copy, "..")) {
    curlx_safefree(copy);
    return NULL;
  }

  return copy;
}

/*
 * Copies a filename part and returns an ALLOCATED data buffer.
 */
static char *parse_filename(const char *ptr, size_t len, char stop)
{
  char *copy;
  char *p;
  char *q;

  copy = curlx_memdup0(ptr, len);
  if(!copy)
    return NULL;

  p = copy;
  if(stop) {
    /* a Content-Disposition: header */
    if(*p == '\'' || *p == '"') {
      /* store the starting quote */
      stop = *p;
      p++;
    }

    /* scan for the end letter and stop there */
    q = strchr(p, stop);
    if(q)
      *q = '\0';
  }
  else {
    /* this is a Location: header, so we need to trim off any queries and
       fragments present */
    q = strchr(p, '?'); /* trim off query, if present */
    if(q)
      *q = '\0';
    q = strchr(p, '#'); /* trim off fragment, if present */
    if(q)
      *q = '\0';
  }
  return safe_filename(copy, p);
}

/*
 * Tell if the filenames curl creates on this system are UTF-8 encoded.
 */
static bool filenames_are_utf8(void)
{
#ifdef _WIN32
#ifdef _UNICODE
  /* converted from UTF-8 when the file is opened */
  return TRUE;
#else
  return GetACP() == CP_UTF8;
#endif
#elif defined(HAVE_LANGINFO_H) && defined(HAVE_NL_LANGINFO)
  /* go with the character set of the user's locale, which also is what
     other tools use to show and to read filenames */
  const char *codeset = nl_langinfo(CODESET);
  return codeset && (curl_strequal(codeset, "UTF-8") ||
                     curl_strequal(codeset, "UTF8"));
#else
  return FALSE;
#endif
}

/*
 * Tell if the string is well-formed UTF-8 (RFC 3629): no overlong forms, no
 * surrogates and nothing above U+10FFFF.
 */
static bool valid_utf8(const unsigned char *s, size_t len)
{
  while(len) {
    size_t n;
    size_t i;
    /* the range allowed for the second byte of the sequence */
    unsigned char low = 0x80;
    unsigned char high = 0xBF;

    if(*s < 0x80)
      n = 1;
    else if(*s >= 0xC2 && *s <= 0xDF)
      n = 2;
    else if(*s >= 0xE0 && *s <= 0xEF) {
      n = 3;
      if(*s == 0xE0)
        low = 0xA0;
      else if(*s == 0xED)
        high = 0x9F;
    }
    else if(*s >= 0xF0 && *s <= 0xF4) {
      n = 4;
      if(*s == 0xF0)
        low = 0x90;
      else if(*s == 0xF4)
        high = 0x8F;
    }
    else
      return FALSE;

    if(n > len)
      return FALSE;
    if(n > 1 && (s[1] < low || s[1] > high))
      return FALSE;
    for(i = 2; i < n; i++) {
      if((s[i] & 0xC0) != 0x80)
        return FALSE;
    }
    s += n;
    len -= n;
  }
  return TRUE;
}

/*
 * Decodes the value of a 'filename*' parameter (RFC 8187), which looks like
 * UTF-8'en'%e2%82%ac%20rates.txt
 *
 * Returns an ALLOCATED filename, or NULL if the value is malformed, is not
 * UTF-8 or holds a name that this system cannot store as it is. The plain
 * 'filename' parameter is the fallback then.
 */
static char *decode_ext_filename(const char *p, const char *end)
{
  const char *value;
  char *copy;
  size_t len = 0;
  bool ascii = TRUE;

  /* the charset, UTF-8 is the only one a recipient has to support */
  if((end - p < 6) || !curl_strnequal(p, "UTF-8'", 6))
    return NULL;
  p += 6;

  /* the optional language tag */
  while((p < end) && (ISALNUM(*p) || (*p == '-')))
    p++;
  if((p == end) || (*p != '\''))
    return NULL;
  value = ++p;

  /* the value ends at the next parameter or at the end of the header, without
     the whitespace before that */
  while((p < end) && *p && (*p != ';'))
    p++;
  while((p > value) && ISSPACE(p[-1]))
    p--;
  end = p;
  if(end == value)
    return NULL;

  copy = curlx_malloc((size_t)(end - value) + 1);
  if(!copy)
    return NULL;

  /* percent-encoded octets and the "attr-char" set */
  for(p = value; p < end; len++) {
    unsigned char c;
    if(*p == '%') {
      if((end - p < 3) || !ISXDIGIT(p[1]) || !ISXDIGIT(p[2]))
        goto fail;
      c = (unsigned char)((curlx_hexval(p[1]) << 4) | curlx_hexval(p[2]));
      p += 3;
    }
    else if(ISALNUM(*p) || strchr("!#$&+-.^_`|~", *p))
      c = (unsigned char)*p++;
    else
      goto fail;

    if(!c || (c == '\r') || (c == '\n'))
      /* a 'filename' cannot hold these since a header cannot, and they would
         cut off the name here */
      goto fail;
    if(c >= 0x80)
      ascii = FALSE;
    copy[len] = (char)c;
  }
  copy[len] = '\0';

  /* a name that is not plain ASCII is used only if it is the UTF-8 it claims
     to be and this system stores filenames as UTF-8 */
  if(!ascii &&
     (!valid_utf8((const unsigned char *)copy, len) || !filenames_are_utf8()))
    goto fail;

  return safe_filename(copy, copy);

fail:
  curlx_free(copy);
  return NULL;
}

int tool_write_headers(struct HdrCbData *hdrcbdata, FILE *stream)
{
  struct curl_slist *h = hdrcbdata->headlist ?
    hdrcbdata->headlist->first : NULL;
  int rc = 1;
  while(h) {
    /* not "handled", show it */
    size_t len = strlen(h->data);
    if(len != fwrite(h->data, 1, len, stream))
      goto fail;
    h = h->next;
  }
  rc = 0; /* success */
fail:
  slist_wc_free_all(hdrcbdata->headlist);
  hdrcbdata->headlist = NULL;
  return rc;
}

/* Store a header until the output filename has been decided. */
static size_t buffer_header(struct HdrCbData *hdrcbdata,
                            const char *str, size_t cb)
{
  char *clone = curlx_memdup0(str, cb);
  if(clone) {
    struct slist_wc *entry = slist_wc_append(hdrcbdata->headlist, clone);
    curlx_free(clone);
    if(!entry)
      goto fail;
    hdrcbdata->headlist = entry;
  }
  else
    goto fail;
  return cb;
fail:
  slist_wc_free_all(hdrcbdata->headlist);
  hdrcbdata->headlist = NULL;
  return CURL_WRITEFUNC_ERROR;
}

/*
 * Store the received etag for writing once the transfer succeeds.
 */
static size_t save_etag(const char *etag_h, const char *endp,
                        struct per_transfer *per)
{
  const char *eot = endp - 1;
  if(*eot == '\n') {
    while(ISBLANK(*etag_h) && (etag_h < eot))
      etag_h++;
    while(ISSPACE(*eot))
      eot--;

    if(eot >= etag_h) {
      size_t etag_length = (size_t)(eot - etag_h + 1);
      char *etag = curlx_memdup0(etag_h, etag_length);
      if(!etag)
        return CURL_WRITEFUNC_ERROR;
      curlx_free(per->etag);
      per->etag = etag;
      curl_easy_getinfo(per->curl, CURLINFO_REDIRECT_COUNT,
                        &per->etag_redirects);
    }
  }
  return 0; /* ok */
}

static bool set_filename(struct OutStruct *outs,
                         struct per_transfer *per, char *filename)
{
  if(outs->stream) {
    /* indication of problem, get out! */
    curlx_free(filename);
    return FALSE;
  }
  if(outs->alloc_filename)
    curlx_safefree(outs->filename);

  if(per->config->output_dir) {
    char *f = curl_maprintf("%s/%s", per->config->output_dir, filename);
    curlx_free(filename);
    if(!f)
      return FALSE;
    outs->filename = curlx_strdup(f);
    curl_free(f);
    if(!outs->filename)
      return FALSE;
  }
  else
    outs->filename = filename;
  return TRUE;
}

/*
 * Moves to the ';' that ends the current Content-Disposition parameter, or
 * to the end of the header. A ';' within a quoted string does not count, and
 * a backslash within a quoted string escapes the character after it.
 */
static const char *cd_next_param(const char *p, const char *end)
{
  bool quoted = FALSE;
  while((p < end) && *p && (quoted || (*p != ';'))) {
    if(quoted && (*p == '\\') && (p + 1 < end) && p[1])
      p++; /* the escaped character is not a quote */
    else if(*p == '"')
      quoted = !quoted;
    p++;
  }
  return p;
}

/*
 * This function sets the filename where output shall be written when curl
 * options --remote-name (-O) and --remote-header-name (-J) have been
 * simultaneously given and additionally server returns an HTTP
 * Content-Disposition header specifying a filename property.
 */
static size_t content_disposition(const char *str, const char *end,
                                  size_t cb, struct per_transfer *per,
                                  long response) /* response code */
{
  struct HdrCbData *hdrcbdata = &per->hdrcbdata;
  struct OutStruct *outs = &per->outs;

  if(per->config->followlocation && (cb > 9) &&
     checkprefix("Location:", str) && (response/100 == 3)) {
    /* When following redirects, get the name off the location header as a
       temporary measure in case there is no Content-Disposition */
    const char *p = &str[9];
    curlx_str_passblanks(&p);
    if(p < end) { /* as a precaution */
      char *filename = parse_filename(p, cb - (p - str), 0);
      if(filename) {
        if(!set_filename(outs, per, filename))
          return CURL_WRITEFUNC_ERROR;
        outs->alloc_filename = TRUE;
        outs->is_cd_filename = TRUE; /* set to avoid clobbering existing files
                                        by default */
      }
    }
  }
  else if((cb > 20) && checkprefix("Content-disposition:", str)) {
    const char *p = str + 20;
    char *filename = NULL;
    /* look for the 'filename*=' and 'filename=' parameters. A 'filename*='
       that can be used gets picked over 'filename=', whichever comes first
       (RFC 6266 section 4.3) */
    for(;;) {
      bool extended = FALSE;

      while((p < end) && *p && !ISALPHA(*p))
        p++;
      if(p > end - 9)
        break;

      if(curl_strnequal(p, "filename=", 9))
        p += 9;
      else if((p <= end - 10) && curl_strnequal(p, "filename*=", 10)) {
        extended = TRUE;
        p += 10;
      }
      else {
        /* no match, find next parameter */
        p = cd_next_param(p, end);
        if((p < end) && *p)
          continue;
        else
          break;
      }

      curlx_str_passblanks(&p);
      if(extended) {
        char *decoded = decode_ext_filename(p, end);
        if(decoded) {
          curlx_free(filename);
          filename = decoded;
          break;
        }
      }
      else if(!filename)
        filename = parse_filename(p, cb - (size_t)(p - str), ';');

      /* the other kind of filename parameter may follow */
      p = cd_next_param(p, end);
    }
    if(filename) {
      if(!set_filename(outs, per, filename))
        return CURL_WRITEFUNC_ERROR;
      outs->is_cd_filename = TRUE;
      outs->regular_file = TRUE;
      outs->fopened = FALSE;
      outs->alloc_filename = TRUE;
      hdrcbdata->honor_cd_filename = FALSE; /* done now! */
      if(!tool_create_output_file(outs, per->config))
        return CURL_WRITEFUNC_ERROR;
      if(tool_write_headers(&per->hdrcbdata, outs->stream))
        return CURL_WRITEFUNC_ERROR;
    }
    /* No usable filename in this header. Do not create the output file
       yet: a later Content-Disposition header may still provide a name, and
       opening the URL-derived name here would truncate an existing file
       that -J is meant to leave alone. The file is created once the body
       arrives (or at the end of the transfer) and any buffered headers are
       written then. */
  } /* content-disposition handling */

  if(hdrcbdata->honor_cd_filename &&
     hdrcbdata->config->show_headers) {
    /* still awaiting the Content-Disposition header */
    return buffer_header(hdrcbdata, str, cb);
  }

  return 0; /* ok */
}

/*
 * callback for CURLOPT_HEADERFUNCTION
 *
 * 'size' is always 1
 */
size_t tool_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
  struct per_transfer *per = userdata;
  struct HdrCbData *hdrcbdata = &per->hdrcbdata;
  struct OutStruct *outs = &per->outs;
  struct OutStruct *heads = &per->heads;
  const char *str = ptr;
  const size_t cb = size * nmemb;
  const char *end = ptr + cb;
  bool cd_checked = FALSE;
  bool status_line;

  if(!per->config)
    return CURL_WRITEFUNC_ERROR;

#ifdef DEBUGBUILD
  if(size * nmemb > (size_t)CURL_MAX_HTTP_HEADER) {
    warnf("Header data exceeds write limit");
    return CURL_WRITEFUNC_ERROR;
  }
#endif

#ifdef _WIN32
  /* Discard incomplete UTF-8 sequence buffered from body */
  if(outs->utf8seq[0])
    memset(outs->utf8seq, 0, sizeof(outs->utf8seq));
#endif

  /* If the last header was empty, check scheme again as we follow
   * protocol switches on redirects */
  if(!per->out_scheme || per->was_last_header_empty) {
    char *scheme;
    curl_easy_getinfo(per->curl, CURLINFO_SCHEME, &scheme);
    per->out_scheme = proto_token(scheme);
    per->num_headers = 0;
  }
  per->was_last_header_empty = (ptr[0] == '\r' || ptr[0] == '\n');

  /* the status line is not a header, even with a colon in its text */
  status_line = (cb >= 5) &&
                (checkprefix("HTTP/", str) || checkprefix("RTSP/", str));

  /* count it here, -J may hold it back below */
  if(hdrcbdata->config->writeout && !status_line && memchr(ptr, ':', cb))
    per->num_headers++;

  /*
   * Write header data when curl option --dump-header (-D) is given.
   */

  if(per->config->headerfile && heads->stream) {
    size_t rc = fwrite(ptr, size, nmemb, heads->stream);
    if(rc != nmemb)
      return rc;
    /* flush the stream to send off what we got earlier */
    if(fflush(heads->stream)) {
      errorf("Failed writing headers to %s", per->config->headerfile);
      return CURL_WRITEFUNC_ERROR;
    }
  }

  if((per->out_scheme == proto_http || per->out_scheme == proto_https)) {
    long response = 0;
    curl_easy_getinfo(per->curl, CURLINFO_RESPONSE_CODE, &response);

    if((response / 100 != 2) && (response / 100 != 3))
      /* only care about etag and content-disposition headers in 2xx and 3xx
         responses */
      ;
    else if(per->config->etag_save_file && per->etag_save.stream &&
            /* match only header that start with etag (case insensitive) */
            checkprefix("etag:", str)) {
      size_t rc = save_etag(&str[5], end, per);
      if(rc)
        return rc;
    }

    /* Parse the content-disposition and location headers. When
       honor_cd_filename is true, other headers may be stored until the
       content-disposition header is reached, at which point the saved headers
       can be written. That means the content_disposition() may return an rc
       when it has saved a different header for writing later. */
    else if(hdrcbdata->honor_cd_filename) {
      size_t rc = content_disposition(str, end, cb, per, response);
      if(rc)
        return rc;
      /* remember that this was checked to avoid duplicating it further
         down */
      cd_checked = TRUE;
    }
  }

  if(hdrcbdata->config->show_headers && !outs->out_null &&
     (per->out_scheme == proto_http || per->out_scheme == proto_https ||
      per->out_scheme == proto_rtsp || per->out_scheme == proto_rtsps ||
      per->out_scheme == proto_file)) {
    /* bold headers only for selected protocols */
    const char *value = NULL;

    /* Informational responses, and ETag headers handled by --etag-save,
       bypass the content-disposition handling above. Do not open the output
       file until the filename decision is complete. Only for HTTP(S). */
    if(hdrcbdata->honor_cd_filename && !cd_checked &&
       (per->out_scheme == proto_http || per->out_scheme == proto_https))
      return buffer_header(hdrcbdata, str, cb);

    if(!outs->stream && !tool_create_output_file(outs, per->config))
      return CURL_WRITEFUNC_ERROR;

    if(!status_line && global->isatty &&
#ifdef _WIN32
       tool_term_has_bold &&
#endif
       global->styled_output)
      value = memchr(ptr, ':', cb);
    if(value) {
      size_t namelen = value - ptr;
      curl_mfprintf(outs->stream, BOLD "%.*s" BOLDOFF ":", (int)namelen, ptr);
#ifndef LINK
      fwrite(&value[1], cb - namelen - 1, 1, outs->stream);
#else
      if(curl_strnequal("Location", ptr, namelen)) {
        write_linked_location(per->curl, &value[1], cb - namelen - 1,
                              outs->stream);
      }
      else
        fwrite(&value[1], cb - namelen - 1, 1, outs->stream);
#endif
    }
    else
      /* not "handled", show it */
      fwrite(ptr, cb, 1, outs->stream);
  }
  return cb;
}
