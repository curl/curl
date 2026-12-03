#ifndef HEADER_CURL_TOOL_OPERATE_H
#define HEADER_CURL_TOOL_OPERATE_H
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

#include "tool_cb_hdr.h"
#include "tool_cb_prg.h"
#include "tool_cfgable.h"

struct split_seg;

struct per_transfer {
  char errorbuffer[CURL_ERROR_SIZE];
  /* double linked */
  struct per_transfer *next;
  struct per_transfer *prev;
  struct OperationConfig *config; /* for this transfer */
  const struct curl_certinfo *certinfo;
  CURL *curl;
  curl_mime *mimepost;
  /* NULL or malloced */
  char *uploadfile;
  long retry_remaining;
  CURLcode retry_result; /* result of the attempt before a delayed retry */
  long num_retries; /* counts the performed retries */
  struct curltime start; /* start of this transfer */
  struct curltime retrystart;
  char *url;
  curl_off_t urlnum; /* the index of the given URL */
  curl_off_t resume_from; /* resume offset for this transfer */
  char *outfile;
  const char *out_scheme; /* scheme of current header output */
  int infd;
  struct ProgressData progressbar;
  struct OutStruct outs;
  struct OutStruct heads;
  struct OutStruct etag_save;
  char *etag;
  long etag_redirects; /* redirect count when the ETag was received */
  struct HdrCbData hdrcbdata;
  long num_headers;
  struct curltime retry_start; /* when doing parallel transfers, a retry
                                  transfer waits 'retry_delay_ms' from this
                                  time before it gets started (again) */
  timediff_t retry_delay_ms;
  /* for parallel progress bar */
  curl_off_t dltotal;
  curl_off_t dlnow;
  curl_off_t dlretry; /* downloaded bytes kept across resumed retries */
  curl_off_t ultotal;
  curl_off_t ulnow;
  curl_off_t uploadfilesize; /* expected total amount */
  curl_off_t uploadedsofar; /* amount delivered from the callback */
  struct split_seg *seg; /* set when part of a --split download */
  /* for --write-out, the whole of a download that used added transfers */
  curl_off_t split_size;
  curl_off_t split_us;
  long split_connects; /* connections the added transfers made */
  uint32_t retry_sleep_default;
  uint32_t retry_sleep;
  BIT(infdopen); /* TRUE if infd needs closing */
  BIT(readtimedout); /* input wait reached --max-time */
  BIT(noprogress);
  BIT(terminal_binary_ok);
  BIT(was_last_header_empty);

  BIT(added); /* set TRUE when added to the multi handle */
  BIT(abort); /* when doing parallel transfers and this is TRUE then a critical
                 error (eg --fail-early) has occurred in another transfer and
                 this transfer gets aborted in the progress callback */
  BIT(skip);  /* considered already done */
  BIT(split_allowed); /* the options allow --split for this download */
  BIT(split_ok); /* may still become a split download */
  BIT(split_part); /* added to get a part of a split download */
  BIT(split_stats); /* split_size, split_us and split_connects are set */
};

CURLcode operate(int argc, argv_item_t argv[]);
void single_transfer_cleanup(void);

extern struct per_transfer *transfers; /* first node */

#endif /* HEADER_CURL_TOOL_OPERATE_H */
