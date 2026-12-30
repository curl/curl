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
 * Returns TRUE if the value of a Trailer: header lists
 * Content-Disposition, meaning a Content-Disposition header may still
 * be sent as a trailer after the response body.
 */
static bool trailer_lists_cd(const char *str, const char *end)
{
  const char *p = str + 8; /* skip "Trailer:" */
  while(p < end) {
    const char *tok;
    size_t len;
    while((p < end) && (*p == ' ' || *p == '\t' || *p == ','))
      p++;
    if((p >= end) || (*p == '\r') || (*p == '\n'))
      break; /* the end of the header value */
    tok = p;
    while((p < end) && (*p != ',') && (*p != ' ') && (*p != '\t') &&
          (*p != '\r') && (*p != '\n'))
      p++;
    len = (size_t)(p - tok);
    if((len == 19) && curl_strnequal(tok, "Content-Disposition", 19))
      return TRUE;
  }
  return FALSE;
}

/*
 * Track whether a Content-Disposition trailer has been announced for
 * the current response: the state is reset when a new response starts
 * and set when a Trailer: header lists Content-Disposition, meaning a
 * Content-Disposition header may still be sent as a trailer after the
 * response body.
 */
static void track_cd_trailer(struct HdrCbData *hdrcbdata,
                             const char *str, const char *end)
{
  if(checkprefix("HTTP/", str))
    /* a new response starts: no Content-Disposition trailer has been
       announced for it yet */
    hdrcbdata->cd_trailer_announced = FALSE;
  else if(hdrcbdata->honor_cd_filename && checkprefix("Trailer:", str) &&
          trailer_lists_cd(str, end))
    /* a Content-Disposition header may still arrive as a trailer,
       after the response body */
    hdrcbdata->cd_trailer_announced = TRUE;
}

/*
 * Returns TRUE if the header block that just ended was preceded by an
 * announced Content-Disposition trailer and writing the response body
 * to the URL-derived output file would truncate an existing file. In
 * that case the -J filename decision is not final until the trailer
 * arrives, which is after the body, so the transfer must be refused
 * before an existing file is touched. When no file exists, nothing
 * can be clobbered and the transfer is left to proceed as before.
 *
 * Informational (1xx) responses and 304 responses carry no body, so
 * they cannot clobber anything: the refusal only applies to the final
 * response, whose own header block ends before its body is written.
 * The protection also only applies to the default clobber mode: with
 * CLOBBER_NEVER the output file is never truncated, and with
 * CLOBBER_ALWAYS the user explicitly asked for the overwrite that
 * --clobber documents as overriding -J.
 */
static bool cd_trailer_would_clobber(struct per_transfer *per,
                                     const char *str, size_t cb,
                                     long response)
{
  struct HdrCbData *hdrcbdata = &per->hdrcbdata;
  struct OutStruct *outs = &per->outs;

  if((cb <= 2) && (str[0] == '\r' || str[0] == '\n') &&
     (response / 100 != 1) && (response != 304) &&
     hdrcbdata->honor_cd_filename && hdrcbdata->cd_trailer_announced &&
     !outs->stream && outs->filename && !outs->is_cd_filename &&
     (per->config->file_clobber_mode == CLOBBER_DEFAULT)) {
    curlx_struct_stat st;
    if(!curlx_stat(outs->filename, &st) && S_ISREG(st.st_mode)) {
      warnf("Refusing to overwrite '%s': the server announced a "
            "Content-Disposition trailer", outs->filename);
      return TRUE;
    }
  }
  return FALSE;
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
    /* look for the 'filename=' parameter (encoded filenames (*=) are not
       supported) */
    for(;;) {
      char *filename;
      size_t len;

      while((p < end) && *p && !ISALPHA(*p))
        p++;
      if(p > end - 9)
        break;

      if(!curl_strnequal(p, "filename=", 9)) {
        /* no match, find next parameter */
        while((p < end) && *p && (*p != ';'))
          p++;
        if((p < end) && *p)
          continue;
        else
          break;
      }
      p += 9;

      curlx_str_passblanks(&p);
      len = cb - (size_t)(p - str);
      filename = parse_filename(p, len, ';');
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
      break;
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

    track_cd_trailer(hdrcbdata, str, end);

    if(cd_trailer_would_clobber(per, str, cb, response))
      /* The end of a header block (or of a trailer block) while a
         Content-Disposition trailer was announced */
      return CURL_WRITEFUNC_ERROR;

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
    if(hdrcbdata->honor_cd_filename &&
       (!cd_checked || (per->retry_remaining > 0) ||
        (per->num_retries > 0)) &&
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
