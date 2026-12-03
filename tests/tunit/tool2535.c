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
#include "unitcheck.h"
#include "tool_split.h"

static CURLcode test_tool2535(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE

  struct fcase {
    curl_off_t rate;
    curl_off_t before;
    unsigned int k;
    bool faster;
  };
  static const struct fcase fcases[] = {
    { 150, 100, 1, TRUE },     /* +50 % needed for a 2nd transfer */
    { 149, 100, 1, FALSE },
    { 125, 100, 2, TRUE },     /* +25 % for a 3rd */
    { 124, 100, 2, FALSE },
    { 117, 100, 3, TRUE },     /* +17 % for a 4th */
    { 116, 100, 3, FALSE },
    { 100, 100, 1, FALSE },    /* the link was already full */
  };

  struct ucase {
    curl_off_t rate;
    curl_off_t before;
    bool full;
  };
  static const struct ucase ucases[] = {
    { 100, 100, TRUE },        /* one more transfer, same total speed */
    { 85, 100, TRUE },
    { 84, 100, FALSE },        /* slower: connections slowing down */
    { 32, 100, FALSE },
    { 140, 100, TRUE },
  };

  struct scase {
    curl_off_t got;
    curl_off_t total;
    unsigned int live;
    bool starved;
  };
  static const struct scase scases[] = {
    { 24, 100, 2, TRUE },      /* less than half of an even share of 2 */
    { 25, 100, 2, FALSE },
    { 16, 100, 3, TRUE },
    { 17, 100, 3, FALSE },
    { 50, 100, 2, FALSE },
  };

  struct gcase {
    bool write_bound;
    curl_off_t rate;
    curl_off_t before;
    curl_off_t got;
    curl_off_t total;
    unsigned int live;
    bool back;
  };
  static const struct gcase gcases[] = {
    /* full path: same total, the new transfer starved */
    { FALSE, 100, 100, 20, 100, 2, TRUE },
    /* same total, but the new transfer got its share */
    { FALSE, 100, 100, 50, 100, 2, FALSE },
    /* total dropped: slowing down on a lossy path, keep it */
    { FALSE, 60, 100, 20, 100, 2, FALSE },
    /* storing the data is the limit: always back */
    { TRUE, 60, 100, 50, 100, 2, TRUE },
    { TRUE, 100, 100, 50, 100, 2, TRUE },
  };

  struct wcase {
    timediff_t busy_us;
    timediff_t ms;
    bool bound;
  };
  static const struct wcase wcases[] = {
    { 600000, 1000, TRUE },    /* storing took 60 % of the window */
    { 500001, 1000, TRUE },
    { 500000, 1000, FALSE },
    { 2000, 1200, FALSE },     /* a network-bound download */
    { 0, 1000, FALSE },
  };

  struct ncase {
    unsigned int live;
    unsigned int top;
    bool fresh;
    curl_off_t rate;
    curl_off_t best;
    bool grow;
    bool steady;
    bool write_bound;
    split_step step;
  };
  static const struct ncase ncases[] = {
    /* a transfer ended: replace it, measured or not */
    { 2, 3, FALSE, 0, 0, FALSE, FALSE, FALSE, SPLIT_STEP_REPLACE },
    { 3, 4, TRUE, 10, 100, TRUE, TRUE, FALSE, SPLIT_STEP_REPLACE },
    /* nothing between measurements */
    { 1, 1, FALSE, 10, 100, TRUE, TRUE, FALSE, SPLIT_STEP_NONE },
    /* much slower than the best window: add one, trials or not */
    { 2, 2, TRUE, 66, 100, FALSE, FALSE, FALSE, SPLIT_STEP_RECOVER },
    { 3, 2, TRUE, 66, 100, TRUE, TRUE, FALSE, SPLIT_STEP_RECOVER },
    /* not that much slower: a trial only from a settled speed */
    { 2, 2, TRUE, 67, 100, TRUE, TRUE, FALSE, SPLIT_STEP_TRY },
    { 2, 2, TRUE, 67, 100, TRUE, FALSE, FALSE, SPLIT_STEP_NONE },
    { 2, 2, TRUE, 100, 100, FALSE, TRUE, FALSE, SPLIT_STEP_NONE },
    { 1, 1, TRUE, 100, 100, TRUE, TRUE, FALSE, SPLIT_STEP_TRY },
    /* storing the data is the limit: no more transfers at all */
    { 2, 3, FALSE, 0, 0, FALSE, FALSE, TRUE, SPLIT_STEP_NONE },
    { 1, 1, TRUE, 30, 100, TRUE, TRUE, TRUE, SPLIT_STEP_NONE },
    { 1, 1, TRUE, 100, 100, TRUE, TRUE, TRUE, SPLIT_STEP_NONE },
  };

  struct ccase {
    curl_off_t pos;
    curl_off_t end;
    curl_off_t rate;
    timediff_t setup_ms;
    timediff_t rtt_ms;
    curl_off_t at;
  };
  static const struct ccase ccases[] = {
    /* 100 MB left at 1 MB/s on a 300 ms path: 0.6 MB arrive during the
       setup, the rest is halved */
    { 0, 100000000, 1000000, 600, 300, 50300000 },
    { 20000000, 100000000, 1000000, 600, 300, 60300000 },
    /* less than 30 round trips left */
    { 0, 8999999, 1000000, 600, 300, -1 },
    { 0, 9000000, 1000000, 600, 300, 4800000 },
    /* less than 2 seconds left on a fast short path */
    { 0, 199999999, 100000000, 2, 1, -1 },
    { 0, 200000000, 100000000, 2, 1, 100100000 },
    /* the new part would be below 1 MiB */
    { 0, 90000, 10000, 600, 300, -1 },
    /* the setup takes longer than what is left */
    { 0, 100000000, 1000000, 200000, 300, -1 },
    /* no speed known */
    { 0, 100000000, 0, 600, 300, -1 },
  };
  size_t i;

  for(i = 0; i < CURL_ARRAYSIZE(fcases); i++) {
    if(split_faster(fcases[i].rate, fcases[i].before, fcases[i].k) !=
       fcases[i].faster) {
      curl_mprintf("split_faster case %zu wrong\n", i);
      unitfail++;
    }
  }
  for(i = 0; i < CURL_ARRAYSIZE(ucases); i++) {
    if(split_full(ucases[i].rate, ucases[i].before) != ucases[i].full) {
      curl_mprintf("split_full case %zu wrong\n", i);
      unitfail++;
    }
  }
  for(i = 0; i < CURL_ARRAYSIZE(scases); i++) {
    if(split_starved(scases[i].got, scases[i].total, scases[i].live) !=
       scases[i].starved) {
      curl_mprintf("split_starved case %zu wrong\n", i);
      unitfail++;
    }
  }
  for(i = 0; i < CURL_ARRAYSIZE(gcases); i++) {
    const struct gcase *c = &gcases[i];
    if(split_give_back(c->write_bound, c->rate, c->before, c->got,
                       c->total, c->live) != c->back) {
      curl_mprintf("split_give_back case %zu wrong\n", i);
      unitfail++;
    }
  }
  for(i = 0; i < CURL_ARRAYSIZE(wcases); i++) {
    if(split_write_bound(wcases[i].busy_us, wcases[i].ms) !=
       wcases[i].bound) {
      curl_mprintf("split_write_bound case %zu wrong\n", i);
      unitfail++;
    }
  }
  for(i = 0; i < CURL_ARRAYSIZE(ncases); i++) {
    const struct ncase *c = &ncases[i];
    split_step step = split_next(c->live, c->top, c->fresh, c->rate,
                                 c->best, c->grow, c->steady,
                                 c->write_bound);
    if(step != c->step) {
      curl_mprintf("split_next case %zu: %d, expected %d\n", i, (int)step,
                   (int)c->step);
      unitfail++;
    }
  }
  for(i = 0; i < CURL_ARRAYSIZE(ccases); i++) {
    const struct ccase *c = &ccases[i];
    curl_off_t at = split_cut(c->pos, c->end, c->rate, c->setup_ms,
                              c->rtt_ms);
    if(at != c->at) {
      curl_mprintf("split_cut case %zu: %" CURL_FORMAT_CURL_OFF_T
                   ", expected %" CURL_FORMAT_CURL_OFF_T "\n", i, at, c->at);
      unitfail++;
    }
  }

  UNITTEST_END_SIMPLE
}
