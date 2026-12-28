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
 * Parse dates with curl_getdate, read environment variables with curl_getenv,
 * and compare ASCII strings with curl_strequal and curl_strnequal.
 * </DESC>
 */
#include <stdio.h>
#include <time.h>

#include <curl/curl.h>

int main(void)
{
  time_t parsed;
  char *env_val;

  /* Parse an HTTP-format date string into epoch seconds */
  parsed = curl_getdate("Sun, 06 Nov 1994 08:49:37 GMT", NULL);
  printf("Parsed timestamp: %ld\n", (long)parsed);

  /* Portably read an environment variable and free the returned copy */
  env_val = curl_getenv("CURL_EXAMPLE_MODE");
  if(env_val) {
    if(curl_strequal(env_val, "verbose"))
      printf("Verbose mode requested\n");
    else if(curl_strnequal(env_val, "debug", 5))
      printf("Debug mode prefix detected\n");
    curl_free(env_val);
  }

  return 0;
}
