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

#include "tool_operate.h"
#include "tool_cfgable.h"
#include "tool_doswin.h"
#include "tool_operhlp.h"
#include "tool_msgs.h"

void clean_getout(struct OperationConfig *config)
{
  if(config) {
    struct getout *next;
    struct getout *node = config->url_list;

    while(node) {
      next = node->next;
      curlx_safefree(node->url);
      curlx_safefree(node->outfile);
      curlx_safefree(node->infile);
      curlx_safefree(node);
      node = next;
    }
    config->url_list = NULL;
    single_transfer_cleanup();
  }
}

bool output_expected(const char *url, const char *uploadfile)
{
  if(!uploadfile)
    return TRUE;  /* download */
  if(checkprefix("http://", url) || checkprefix("https://", url))
    return TRUE;  /* HTTP(S) upload */

  return FALSE; /* non-HTTP upload, probably no output should be expected */
}

bool stdin_upload(const char *uploadfile)
{
  return !strcmp(uploadfile, "-") || !strcmp(uploadfile, ".");
}

/* Convert a CURLUcode into a CURLcode */
CURLcode urlerr_cvt(CURLUcode ucode)
{
  if(ucode == CURLUE_OUT_OF_MEMORY)
    return CURLE_OUT_OF_MEMORY;
  else if(ucode == CURLUE_UNSUPPORTED_SCHEME)
    return CURLE_UNSUPPORTED_PROTOCOL;
  else if(ucode == CURLUE_LACKS_IDN)
    return CURLE_NOT_BUILT_IN;
  else if(ucode == CURLUE_BAD_HANDLE)
    return CURLE_BAD_FUNCTION_ARGUMENT;
  return CURLE_URL_MALFORMAT;
}

/*
 * Adds the filename to the URL if it does not already have one.
 * URL is freed before return if the returned pointer is different
 */
CURLcode add_file_name_to_url(CURL *curl, char **inurlp, const char *filename,
                              bool path_as_is)
{
  CURLcode result = CURLE_OUT_OF_MEMORY;
  CURLUcode uerr;
  CURLU *uh = curl_url();
  char *path = NULL;
  char *query = NULL;
  if(uh) {
    const char *ptr;
    uerr = curl_url_set(uh, CURLUPART_URL, *inurlp,
                        CURLU_GUESS_SCHEME | CURLU_NON_SUPPORT_SCHEME |
                        (path_as_is ? CURLU_PATH_AS_IS : 0));
    if(uerr) {
      result = urlerr_cvt(uerr);
      goto out;
    }
    uerr = curl_url_get(uh, CURLUPART_PATH, &path, 0);
    if(uerr) {
      result = urlerr_cvt(uerr);
      goto out;
    }
    uerr = curl_url_get(uh, CURLUPART_QUERY, &query, 0);
    if(uerr == CURLUE_OUT_OF_MEMORY) {
      result = urlerr_cvt(uerr);
      goto out;
    }
    if(!uerr && query) {
      curl_free(query);
      result = CURLE_OK;
      goto out;
    }
    ptr = strrchr(path, '/');
    if(!ptr || !*++ptr) {
      /* The URL path has no filename part, add the local filename. In order
         to be able to do so, we have to create a new URL in another buffer.*/

      /* We only want the part of the local path that is on the right
         side of the rightmost slash and backslash. */
      const char *filep = strrchr(filename, '/');
      const char *file2 = strrchr(filep ? filep : filename, '\\');
      char *encfile;

      if(file2)
        filep = file2 + 1;
      else if(filep)
        filep++;
      else
        filep = filename;

      /* URL encode the filename */
      encfile = curl_easy_escape(curl, filep, 0 /* use strlen */);
      if(encfile) {
        char *newpath;
        char *newurl;
        if(ptr)
          /* there is a trailing slash on the path */
          newpath = curl_maprintf("%s%s", path, encfile);
        else
          /* there is no trailing slash on the path */
          newpath = curl_maprintf("%s/%s", path, encfile);

        curl_free(encfile);

        if(!newpath)
          goto out;
        uerr = curl_url_set(uh, CURLUPART_PATH, newpath, 0);
        curl_free(newpath);
        if(uerr) {
          result = urlerr_cvt(uerr);
          goto out;
        }
        uerr = curl_url_get(uh, CURLUPART_URL, &newurl,
                            CURLU_DEFAULT_SCHEME | CURLU_NO_GUESS_SCHEME);
        if(uerr) {
          result = urlerr_cvt(uerr);
          goto out;
        }
        curlx_free(*inurlp);
        /* make it owned by tool memory */
        *inurlp = curlx_strdup(newurl);
        curl_free(newurl);
        if(*inurlp)
          result = CURLE_OK;
        else
          result = CURLE_OUT_OF_MEMORY;
      }
    }
    else
      result = CURLE_OK;  /* nothing to do */
  }
out:
  curl_url_cleanup(uh);
  curl_free(path);
  return result;
}

#define DEFAULT_FILENAME "curl_response"

/* Extracts the name portion of the URL.
 * Returns a pointer to a heap-allocated string or NULL if
 * no name part, at location indicated by first argument.
 */
CURLcode get_url_file_name(char **filename, const char *url, SANITIZEcode *sc)
{
  CURLU *uh = curl_url();
  char *path = NULL;
  CURLUcode uerr;

  *sc = SANITIZE_ERR_OK;

  if(!uh)
    return CURLE_OUT_OF_MEMORY;

  *filename = NULL;

  uerr = curl_url_set(uh, CURLUPART_URL, url, CURLU_GUESS_SCHEME);
  if(!uerr) {
    uerr = curl_url_get(uh, CURLUPART_PATH, &path, 0);
    curl_url_cleanup(uh);
    uh = NULL;
    if(!uerr) {
      char *pc = NULL, *pc2 = NULL;
      char *end = path + strlen(path);
      /* Remove the entire trailing separator run before searching the path. */
      while(end > path && (end[-1] == '/' || end[-1] == '\\'))
        *--end = 0;
      pc = strrchr(path, '/');
      pc2 = strrchr(pc ? pc + 1 : path, '\\');
      if(pc2)
        pc = pc2;

      if(pc) {
        /* duplicate the string beyond the slash */
        *filename = curlx_strdup(pc + 1);
      }
      else {
        /* no slash => empty string, use default */
        *filename = curlx_strdup(DEFAULT_FILENAME);
        if(*filename)
          warnf("No remote filename, uses \"" DEFAULT_FILENAME "\"");
      }

      curl_free(path);
      if(!*filename)
        return CURLE_OUT_OF_MEMORY;

#if defined(_WIN32) || defined(MSDOS)
      {
        char *sanitized;
        *sc = sanitize_file_name(&sanitized, *filename, 0);
        curlx_safefree(*filename);
        if(*sc)
          return CURLE_BAD_FUNCTION_ARGUMENT;
        *filename = sanitized;
      }
#endif /* _WIN32 || MSDOS */

      return CURLE_OK;
    }
  }
  curl_url_cleanup(uh);
  return urlerr_cvt(uerr);
}

const char *tool_get_validator(CURL *curl)
{
  struct curl_header *header = NULL;
  if(curl_easy_header(curl, "ETag", 0, CURLH_HEADER, -1, &header) &&
     curl_easy_header(curl, "Last-Modified", 0, CURLH_HEADER, -1, &header))
    return NULL;
  return header->value;
}

bool tool_has_validator(CURL *curl, const char *validator)
{
  const char *current = tool_get_validator(curl);
  return current && !strcmp(current, validator);
}
