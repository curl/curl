#ifndef HEADER_CURL_TOOL_SPLIT_H
#define HEADER_CURL_TOOL_SPLIT_H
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

/*
 * --split: one download served by several transfers, each getting its own
 * byte range of the file over its own connection.
 *
 * The download starts as one normal transfer (the "leader"). When it has run
 * for a while and is expected to run a good while longer, the second half of
 * its remaining range is handed to a new transfer. The new transfer's
 * response is checked before the leader is told to stop at the new boundary.
 * Splitting continues while it makes the download faster, up to a limit.
 *
 * The output file always holds a gap-free start of the data: the "head" part
 * writes to it directly, later parts write to temporary files that are
 * appended when everything before them has arrived.
 */

struct per_transfer;
struct OperationConfig;
struct split_group;

struct split_seg {
  struct split_group *group;
  struct split_seg *next;      /* next part of the file */
  struct per_transfer *per;    /* the transfer filling this part, or NULL */
  FILE *part;                  /* temporary file, NULL when it is the head */
  char *partname;              /* name to remove at close, if any */
  struct curl_slist *headers;  /* request headers of an added transfer */
  struct curltime t_add;       /* when the transfer was proposed */
  curl_off_t start;            /* file offset of the first byte */
  curl_off_t end;              /* file offset after the last byte */
  curl_off_t req_end;          /* end of the range the transfer asked for */
  curl_off_t pos;              /* file offset of the next byte */
  curl_off_t cut;              /* proposed new 'end', or -1 */
  curl_off_t skip;             /* stored bytes of data offered again */
  BIT(validated);              /* reply accepted */
  BIT(dropped);                /* reply refused or never came */
  BIT(paused);                 /* write callback paused at 'cut' */
  BIT(stopped);                /* stopped on purpose at 'end' */
  BIT(done);                   /* all of [start, end) is stored */
#ifdef DEBUGBUILD
  BIT(dbg_fail);               /* tests: fails, see CURL_DBG_SPLIT_FAIL */
#endif
};

/* what a split download does next, see split_next() */
typedef enum {
  SPLIT_STEP_NONE,     /* nothing for now */
  SPLIT_STEP_REPLACE,  /* replace a transfer that ended */
  SPLIT_STEP_RECOVER,  /* add one, the download is much slower than it was */
  SPLIT_STEP_TRY       /* add one, then see if it made the download faster */
} split_step;

/* outcome of split_xfer_done() */
typedef enum {
  SPLIT_NORMAL,  /* not (or no longer) a split download, handle as usual */
  SPLIT_DROP,    /* an added transfer that ended, remove it quietly */
  SPLIT_WAIT,    /* the leader's own part is done, keep it until the rest */
  SPLIT_FINAL    /* the whole download is done, finish the leader */
} split_outcome;

/* TRUE if this transfer may be split, judged by the options used */
bool split_allowed(struct OperationConfig *config, struct per_transfer *per);

/* write callback hook, returns TRUE if it handled the data */
bool split_write(struct per_transfer *per, char *buf, size_t len,
                 size_t *retp);

/* the URL the added transfers use */
const char *split_url(struct split_seg *seg);

/* update the per-transfer progress counters for split downloads */
void split_progress(struct per_transfer *per);

/* FALSE for an added transfer that is not (yet) part of the download */
bool split_counted(struct per_transfer *per);

#ifdef UNITTESTS
UNITTEST int split_content_range(const char *v, curl_off_t *first,
                                 curl_off_t *last, curl_off_t *complete);
UNITTEST bool split_faster(curl_off_t rate, curl_off_t before,
                           unsigned int k);
UNITTEST bool split_full(curl_off_t rate, curl_off_t before);
UNITTEST bool split_starved(curl_off_t got, curl_off_t total,
                            unsigned int live);
UNITTEST bool split_give_back(bool write_bound, curl_off_t rate,
                              curl_off_t before, curl_off_t got,
                              curl_off_t total, unsigned int live);
UNITTEST bool split_write_bound(timediff_t busy_us, timediff_t ms);
UNITTEST split_step split_next(unsigned int live, unsigned int top,
                               bool fresh, curl_off_t rate, curl_off_t best,
                               bool grow, bool steady, bool write_bound);
UNITTEST curl_off_t split_cut(curl_off_t pos, curl_off_t end,
                              curl_off_t rate, timediff_t setup_ms,
                              timediff_t rtt_ms);
#endif

/* Run from the main loop for each leader. Unpauses transfers, merges
   finished parts and returns a part that needs a new transfer, if any. */
struct split_seg *split_tick(struct per_transfer *leader, bool room);

/* set up the transfer that serves 'seg', after config2setopts() */
CURLcode split_setup(struct per_transfer *per, struct split_seg *seg);

/* a transfer for 'seg' could not be started */
void split_unwanted(struct split_seg *seg);

/* A transfer that is part of a split download ended with 'result'.
   For SPLIT_FINAL, '*leaderp' is the leader to finish with '*resultp'. */
split_outcome split_xfer_done(struct per_transfer *per, CURLcode *resultp,
                              struct per_transfer **leaderp);

/* the transfer is about to be freed */
void split_forget(struct per_transfer *per);

#endif /* HEADER_CURL_TOOL_SPLIT_H */
