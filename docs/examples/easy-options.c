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
 * Query and iterate libcurl easy options using the curl_easy_option_* API.
 * </DESC>
 */
#include <stdio.h>

#include <curl/curl.h>

int main(void)
{
  const struct curl_easyoption *opt;
  unsigned long count = 0;

  /* Look up an option by name */
  opt = curl_easy_option_by_name("URL");
  if(opt)
    printf("Found by name: %s (id=%d, type=%d)\n",
           opt->name, (int)opt->id, (int)opt->type);

  /* Look up an option by CURLoption id */
  opt = curl_easy_option_by_id(CURLOPT_FOLLOWLOCATION);
  if(opt)
    printf("Found by id: %s (id=%d, type=%d)\n",
           opt->name, (int)opt->id, (int)opt->type);

  /* Iterate over all known easy options */
  opt = curl_easy_option_next(NULL);
  while(opt) {
    count++;
    opt = curl_easy_option_next(opt);
  }
  printf("Total known easy options: %lu\n", count);

  return 0;
}
