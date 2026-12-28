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
#include "urldata.h"
#include "bufq.h"
#include "curl_trc.h"

static const char *tail_err(struct bufq *q)
{
  struct buf_chunk *chunk;

  if(!q->tail) {
    return q->head ? "tail is NULL, but head is not" : NULL;
  }

  chunk = q->head;
  while(chunk) {
    if(chunk == q->tail) {
      if(chunk->next) {
        return "tail points to queue, but not at the end";
      }
      return NULL;
    }
    chunk = chunk->next;
  }
  return "tail not part of queue";
}

static void dump_bufq(struct bufq *q, const char *msg)
{
  struct buf_chunk *chunk;
  const char *terr;
  size_t n;

  curl_mfprintf(stderr, "bufq[chunk_size=%zu, max_chunks=%zu] %s\n",
                q->chunk_size, q->max_chunks, msg);
  curl_mfprintf(stderr, "- queue[\n");
  chunk = q->head;
  while(chunk) {
    curl_mfprintf(stderr, "    chunk[len=%zu, roff=%zu, woff=%zu]\n",
                  chunk->dlen, chunk->r_offset, chunk->w_offset);
    chunk = chunk->next;
  }
  curl_mfprintf(stderr, "  ]\n");
  terr = tail_err(q);
  curl_mfprintf(stderr, "- tail: %s\n", terr ? terr : "ok");
  n = 0;
  chunk = q->spare;
  while(chunk) {
    ++n;
    chunk = chunk->next;
  }
  curl_mfprintf(stderr, "- chunks: %zu\n", q->chunk_count);
  curl_mfprintf(stderr, "- spares: %zu\n", n);
}

static CURLcode dummy_reader(void *ctx, uint8_t *buf, size_t len,
                             size_t *pnread)
{
  struct bufq *q = ctx;
  if(q)
    q->chunk_size = SIZE_MAX;
  memset(buf, 'a', len);
  *pnread = len;
  return CURLE_OK;
}

static void check_sipn_soft_limit_oom(void)
{
  struct bufq q;
  unsigned char data[16];
  size_t n = 0;
  CURLcode result;

  memset(data, 'x', sizeof(data));

  /* Case 1: Curl_bufq_sipn() on full SOFT_LIMIT bufq when alloc fails */
  Curl_bufq_init2(&q, 16, 1, BUFQ_OPT_SOFT_LIMIT);
  result = Curl_bufq_write(&q, data, sizeof(data), &n);
  fail_unless(result == CURLE_OK && n == sizeof(data), "oom1: fill failed");
  q.chunk_size = SIZE_MAX;
  result = Curl_bufq_sipn(&q, 16, dummy_reader, NULL, &n);
  q.chunk_size = 16;
  fail_unless(result == CURLE_OUT_OF_MEMORY,
              "sipn OOM under SOFT_LIMIT must return CURLE_OUT_OF_MEMORY");
  Curl_bufq_free(&q);

  /* Case 2: Curl_bufq_slurp() after first chunk read when 2nd alloc fails */
  Curl_bufq_init2(&q, 16, 1, BUFQ_OPT_SOFT_LIMIT);
  result = Curl_bufq_slurp(&q, dummy_reader, &q, &n);
  q.chunk_size = 16;
  fail_unless(result == CURLE_OUT_OF_MEMORY,
              "slurp OOM under SOFT_LIMIT must return CURLE_OUT_OF_MEMORY");
  Curl_bufq_free(&q);

  /* Case 3: without SOFT_LIMIT, full bufq still returns CURLE_AGAIN */
  Curl_bufq_init2(&q, 16, 1, BUFQ_OPT_NONE);
  result = Curl_bufq_write(&q, data, sizeof(data), &n);
  fail_unless(result == CURLE_OK && n == sizeof(data), "oom3: fill failed");
  result = Curl_bufq_sipn(&q, 16, dummy_reader, NULL, &n);
  fail_unless(result == CURLE_AGAIN,
              "sipn on full non-SOFT_LIMIT bufq must return CURLE_AGAIN");
  Curl_bufq_free(&q);
}

static void check_bufq(size_t pool_spares,
                       size_t chunk_size, size_t max_chunks,
                       size_t wsize, size_t rsize, int opts)
{
  static unsigned char test_data[32 * 1024];

  struct bufq q;
  struct bufc_pool pool;
  size_t max_len = chunk_size * max_chunks;
  CURLcode result;
  ssize_t i;
  size_t n2;
  size_t nwritten, nread;

  if(pool_spares > 0) {
    Curl_bufcp_init(&pool, chunk_size, pool_spares);
    Curl_bufq_initp(&q, &pool, max_chunks, opts);
  }
  else {
    Curl_bufq_init2(&q, chunk_size, max_chunks, opts);
  }

  fail_unless(q.chunk_size == chunk_size, "chunk_size init wrong");
  fail_unless(q.max_chunks == max_chunks, "max_chunks init wrong");
  fail_unless(!q.head, "init: head not NULL");
  fail_unless(!q.tail, "init: tail not NULL");
  fail_unless(!q.spare, "init: spare not NULL");
  fail_unless(Curl_bufq_len(&q) == 0, "init: bufq length != 0");

  result = Curl_bufq_write(&q, test_data, wsize, &n2);
  fail_unless(n2 <= wsize, "write: wrong size returned");
  fail_unless(result == CURLE_OK, "write: wrong result returned");

  /* write empty bufq full */
  nwritten = 0;
  Curl_bufq_reset(&q);
  while(!Curl_bufq_is_full(&q)) {
    result = Curl_bufq_write(&q, test_data, wsize, &n2);
    if(!result) {
      nwritten += n2;
    }
    else if(result != CURLE_AGAIN) {
      fail_unless(result == CURLE_AGAIN, "write-loop: unexpected result");
      break;
    }
  }
  if(nwritten != max_len) {
    curl_mfprintf(stderr, "%zu bytes written, but max_len=%zu\n",
                  nwritten, max_len);
    dump_bufq(&q, "after writing full");
    fail_if(TRUE, "write: bufq full but nwritten wrong");
  }

  /* read full bufq empty */
  nread = 0;
  while(!Curl_bufq_is_empty(&q)) {
    result = Curl_bufq_read(&q, test_data, rsize, &n2);
    if(!result) {
      nread += n2;
    }
    else if(result != CURLE_AGAIN) {
      fail_unless(result == CURLE_AGAIN, "read-loop: unexpected result");
      break;
    }
  }
  if(nread != max_len) {
    curl_mfprintf(stderr, "%zu bytes read, but max_len=%zu\n",
                  nwritten, max_len);
    dump_bufq(&q, "after reading empty");
    fail_if(TRUE, "read: bufq empty but nread wrong");
  }
  if(q.tail) {
    dump_bufq(&q, "after reading empty");
    fail_if(TRUE, "read empty, but tail is not NULL");
  }

  for(i = 0; i < 1000; ++i) {
    result = Curl_bufq_write(&q, test_data, wsize, &n2);
    if(result && result != CURLE_AGAIN) {
      fail_unless(result == CURLE_AGAIN, "rw-loop: unexpected write result");
      break;
    }
    result = Curl_bufq_read(&q, test_data, rsize, &n2);
    if(result && result != CURLE_AGAIN) {
      fail_unless(result == CURLE_AGAIN, "rw-loop: unexpected read result");
      break;
    }
  }

  /* Test SOFT_LIMIT option */
  Curl_bufq_free(&q);
  Curl_bufq_init2(&q, chunk_size, max_chunks, (opts | BUFQ_OPT_SOFT_LIMIT));
  nwritten = 0;
  while(!Curl_bufq_is_full(&q)) {
    result = Curl_bufq_write(&q, test_data, wsize, &n2);
    if(result || n2 != wsize) {
      fail_unless(!result && n2 == wsize, "write should be complete");
      break;
    }
    nwritten += n2;
  }
  if(nwritten < max_len) {
    curl_mfprintf(stderr, "%zu bytes written, but max_len=%zu\n",
                  nwritten, max_len);
    dump_bufq(&q, "after writing full");
    fail_if(TRUE, "write: bufq full but nwritten wrong");
  }
  /* do one more write on a full bufq, should work */
  result = Curl_bufq_write(&q, test_data, wsize, &n2);
  fail_unless(!result && n2 == wsize, "write should be complete");
  nwritten += n2;
  /* see that we get all out again */
  nread = 0;
  while(!Curl_bufq_is_empty(&q)) {
    result = Curl_bufq_read(&q, test_data, rsize, &n2);
    if(result) {
      fail_unless(result, "read-loop: unexpected fail");
      break;
    }
    nread += n2;
  }
  fail_unless(nread == nwritten, "did not get the same out as put in");

  dump_bufq(&q, "at end of test");
  Curl_bufq_free(&q);
  if(pool_spares > 0)
    Curl_bufcp_free(&pool);
}

/* fill a bufq beyond its limit, reset it and check where the chunks went */
static void check_bufq_reset(size_t pool_spares, int opts, size_t spares)
{
  static const unsigned char test_data[64] = { 0 };
  const size_t chunk_size = 16;
  const size_t max_chunks = 2;

  struct bufq q;
  struct bufc_pool pool;
  const struct buf_chunk *chunk;
  CURLcode result;
  size_t n, count;

  opts |= BUFQ_OPT_SOFT_LIMIT;
  if(pool_spares > 0) {
    Curl_bufcp_init(&pool, chunk_size, pool_spares);
    Curl_bufq_initp(&q, &pool, max_chunks, opts);
  }
  else {
    Curl_bufq_init2(&q, chunk_size, max_chunks, opts);
  }

  result = Curl_bufq_write(&q, test_data, 4 * chunk_size, &n);
  fail_unless(!result && n == 4 * chunk_size, "write should be complete");
  fail_unless(q.chunk_count == 4, "wrong chunk count after write");

  Curl_bufq_reset(&q);
  fail_unless(Curl_bufq_is_empty(&q), "reset: bufq not empty");
  fail_unless(!q.tail, "reset: tail not NULL");
  count = 0;
  for(chunk = q.spare; chunk; chunk = chunk->next)
    ++count;
  fail_unless(count == spares, "reset: wrong number of spares");
  fail_unless(q.chunk_count == spares, "reset: wrong chunk count");
  if(q.pool)
    fail_unless(q.pool->spare_count == pool_spares,
                "reset: pool not refilled");

  /* it is full again after writing max_chunks */
  result = Curl_bufq_write(&q, test_data, max_chunks * chunk_size, &n);
  fail_unless(!result && n == max_chunks * chunk_size,
              "write should be complete");
  fail_unless(Curl_bufq_is_full(&q), "bufq should be full");

  Curl_bufq_free(&q);
  if(pool_spares > 0)
    Curl_bufcp_free(&pool);
}

static CURLcode test_unit2601(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE

  struct bufq q;
  size_t n;
  CURLcode result;
  unsigned char buf[16 * 1024];

  Curl_bufq_init(&q, 8 * 1024, 12);
  result = Curl_bufq_read(&q, buf, 128, &n);
  fail_unless(result && result == CURLE_AGAIN, "read empty fail");
  Curl_bufq_free(&q);

  check_bufq(0, 1024, 4, 128, 128, BUFQ_OPT_NONE);
  check_bufq(0, 1024, 4, 129, 127, BUFQ_OPT_NONE);
  check_bufq(0, 1024, 4, 2000, 16000, BUFQ_OPT_NONE);
  check_bufq(0, 1024, 4, 16000, 3000, BUFQ_OPT_NONE);

  check_bufq(0, 8000, 10, 1234, 1234, BUFQ_OPT_NONE);
  check_bufq(0, 8000, 10, 8 * 1024, 4 * 1024, BUFQ_OPT_NONE);

  check_bufq(0, 1024, 4, 128, 128, BUFQ_OPT_NO_SPARES);
  check_bufq(0, 1024, 4, 129, 127, BUFQ_OPT_NO_SPARES);
  check_bufq(0, 1024, 4, 2000, 16000, BUFQ_OPT_NO_SPARES);
  check_bufq(0, 1024, 4, 16000, 3000, BUFQ_OPT_NO_SPARES);

  check_bufq(8, 1024, 4, 128, 128, BUFQ_OPT_NONE);
  check_bufq(8, 8000, 10, 1234, 1234, BUFQ_OPT_NONE);
  check_bufq(8, 1024, 4, 129, 127, BUFQ_OPT_NO_SPARES);

  check_sipn_soft_limit_oom();

  check_bufq_reset(0, BUFQ_OPT_NONE, 2);
  check_bufq_reset(0, BUFQ_OPT_NO_SPARES, 0);
  check_bufq_reset(3, BUFQ_OPT_NONE, 0);

  UNITTEST_END_SIMPLE
}
