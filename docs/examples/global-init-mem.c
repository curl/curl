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
/* <DESC>
 * Initialize libcurl with custom memory allocator callbacks using
 * curl_global_init_mem.
 * </DESC>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <curl/curl.h>

/*
 * If you are using libcurl from multiple threads or libcurl was built with
 * the threaded resolver option then the callback functions must be
 * thread-safe. This example is NOT thread-safe.
 */
static unsigned long alloc_count;

static void *my_malloc(size_t size)
{
  alloc_count++;
  return malloc(size);
}

static void my_free(void *ptr)
{
  free(ptr);
}

static void *my_realloc(void *ptr, size_t size)
{
  alloc_count++;
  return realloc(ptr, size);
}

static char *my_strdup(const char *str)
{
  size_t len = strlen(str) + 1;
  char *copy = (char *)my_malloc(len);
  if(copy)
    memcpy(copy, str, len);
  return copy;
}

static void *my_calloc(size_t nmemb, size_t size)
{
  alloc_count++;
  return calloc(nmemb, size);
}

int main(void)
{
  CURL *curl;
  CURLcode result = curl_global_init_mem(CURL_GLOBAL_ALL,
                                         my_malloc,
                                         my_free,
                                         my_realloc,
                                         my_strdup,
                                         my_calloc);
  if(result != CURLE_OK)
    return (int)result;

  curl = curl_easy_init();
  if(curl) {
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");

    result = curl_easy_perform(curl);
    if(result != CURLE_OK)
      fprintf(stderr, "curl_easy_perform() failed: %s\n",
              curl_easy_strerror(result));

    curl_easy_cleanup(curl);
  }

  curl_global_cleanup();
  printf("Total libcurl allocations: %lu\n", alloc_count);
  return (int)result;
}
