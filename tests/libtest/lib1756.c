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
 * A CURLOPT_COPYPOSTFIELDS that fails to allocate its copy must not leave
 * the handle pointing to the freed previous copy. The memory callbacks
 * overwrite released memory, so a transfer using freed data sends a
 * different body.
 */

static bool t1756_fail;

union t1756_hdr {
  size_t size;
  curl_off_t align_o;
  double align_d;
  void *align_p;
};

static void *t1756_malloc(size_t size)
{
  union t1756_hdr *h;
  if(t1756_fail) {
    t1756_fail = FALSE;
    return NULL;
  }
  /* !checksrc! disable BANNEDFUNC 1 */
  h = malloc(sizeof(*h) + size);
  if(!h)
    return NULL;
  h->size = size;
  return h + 1;
}

static void t1756_free(void *ptr)
{
  if(ptr) {
    union t1756_hdr *h = (union t1756_hdr *)ptr - 1;
    memset(ptr, 'X', h->size);
    /* !checksrc! disable BANNEDFUNC 1 */
    free(h);
  }
}

static void *t1756_realloc(void *ptr, size_t size)
{
  void *n;
  size_t old;
  if(!ptr)
    return t1756_malloc(size);
  old = ((union t1756_hdr *)ptr - 1)->size;
  n = t1756_malloc(size);
  if(!n)
    return NULL;
  memcpy(n, ptr, old < size ? old : size);
  t1756_free(ptr);
  return n;
}

static void *t1756_calloc(size_t nmemb, size_t size)
{
  void *p;
  if(size && nmemb > SIZE_MAX / size)
    return NULL;
  p = t1756_malloc(nmemb * size);
  if(p)
    memset(p, 0, nmemb * size);
  return p;
}

static char *t1756_strdup(const char *str)
{
  size_t len = strlen(str) + 1;
  char *p = t1756_malloc(len);
  if(p)
    memcpy(p, str, len);
  return p;
}

static CURLcode test_lib1756(const char *URL)
{
  CURLcode result;
  CURL *curl;

  if(curl_global_init_mem(CURL_GLOBAL_ALL, t1756_malloc, t1756_free,
                          t1756_realloc, t1756_strdup,
                          t1756_calloc) != CURLE_OK) {
    curl_mfprintf(stderr, "curl_global_init_mem() failed\n");
    return TEST_ERR_MAJOR_BAD;
  }

  curl = curl_easy_init();
  if(!curl) {
    curl_mfprintf(stderr, "curl_easy_init() failed\n");
    curl_global_cleanup();
    return TEST_ERR_MAJOR_BAD;
  }

  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_HEADER, 1L);
  easy_setopt(curl, CURLOPT_COPYPOSTFIELDS, "first");

  /* the copy of the new data fails */
  t1756_fail = TRUE;
  result = curl_easy_setopt(curl, CURLOPT_COPYPOSTFIELDS, "second");
  t1756_fail = FALSE;
  if(result != CURLE_OUT_OF_MEMORY) {
    curl_mfprintf(stderr, "COPYPOSTFIELDS returned %d\n", (int)result);
    result = TEST_ERR_FAILURE;
    goto test_cleanup;
  }

  /* the transfer still sends the previous data */
  result = curl_easy_perform(curl);

test_cleanup:

  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}
