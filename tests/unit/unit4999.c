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

#ifndef CURL_DISABLE_MQTT
#include "urldata.h"
#include "mqtt.h"
#include "hash.h"

struct t4999_chunk {
  const unsigned char *data;
  size_t len;
};

struct t4999_io {
  const struct t4999_chunk *chunks;
  size_t nchunks;
  size_t chunk_idx;
  size_t chunk_off;
  bool blocked;
  unsigned char out[64];
  size_t out_len;
};

static struct t4999_io t4999;

static CURLcode t4999_send(struct Curl_easy *data,
                           const uint8_t *buffer, size_t length, bool eos,
                           size_t *written)
{
  (void)data;
  (void)buffer;
  (void)eos;
  *written = length;
  return CURLE_OK;
}

static CURLcode t4999_recv(struct Curl_easy *data,
                           char *buffer, size_t length, size_t *received)
{
  const struct t4999_chunk *cur;
  size_t avail;

  (void)data;
  *received = 0;

  if(t4999.chunk_idx >= t4999.nchunks)
    return CURLE_AGAIN;

  if(t4999.blocked) {
    t4999.blocked = FALSE;
    return CURLE_AGAIN;
  }

  cur = &t4999.chunks[t4999.chunk_idx];
  avail = cur->len - t4999.chunk_off;
  if(length > avail)
    length = avail;
  memcpy(buffer, cur->data + t4999.chunk_off, length);
  t4999.chunk_off += length;
  *received = length;

  if(t4999.chunk_off == cur->len) {
    t4999.chunk_idx++;
    t4999.chunk_off = 0;
    t4999.blocked = TRUE;
  }
  return CURLE_OK;
}

static void t4999_hash_dtor(void *p)
{
  (void)p;
  fail("unexpected MQTT connection metadata destructor");
}

static size_t t4999_write_cb(char *ptr, size_t size, size_t nmemb,
                             void *userdata)
{
  struct t4999_io *io = userdata;
  size_t total = size * nmemb;
  if(io->out_len + total <= sizeof(io->out)) {
    memcpy(io->out + io->out_len, ptr, total);
    io->out_len += total;
  }
  return total;
}

static CURLcode t4999_setup(void)
{
  CURLcode result = CURLE_OK;
  global_init(CURL_GLOBAL_ALL);
  return result;
}

static void t4999_stop(void)
{
  curl_global_cleanup();
}

static void t4999_run_case(const char *label,
                           const struct t4999_chunk *chunks, size_t nchunks,
                           CURLcode expect_result, bool expect_done,
                           const unsigned char *expect_body,
                           size_t expect_body_len)
{
  static char topic_path[] = "/topic";
  CURL *easy = curl_easy_init();
  struct Curl_easy *data;
  struct connectdata conn;
  CURLcode result;
  bool done = FALSE;
  unsigned int steps;

  fail_unless(easy != NULL, label);
  if(!easy)
    return;

  data = easy;
  memset(&conn, 0, sizeof(conn));
  memset(&t4999, 0, sizeof(t4999));
  t4999.chunks = chunks;
  t4999.nchunks = nchunks;

  Curl_hash_init(&conn.meta_hash, 23, CURL_HASH_TYPE_BYTES, t4999_hash_dtor);
  conn.do_send = t4999_send;
  conn.do_recv = t4999_recv;

  data->conn = &conn;
  data->state.up.path = topic_path;
  data->req.maxdownload = -1;
  result = curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, t4999_write_cb);
  if(!result)
    result = curl_easy_setopt(easy, CURLOPT_WRITEDATA, &t4999);

  if(!result)
    result = Curl_protocol_mqtt.setup_connection(data, &conn);
  if(!result)
    result = Curl_protocol_mqtt.do_it(data, &done);

  for(steps = 0; !result && !done && steps < 64; steps++) {
    result = Curl_protocol_mqtt.doing(data, &done);
  }

  fail_unless(result == expect_result, label);
  if(result == expect_result) {
    fail_unless(done == expect_done, label);
    if(expect_body) {
      fail_unless(t4999.out_len == expect_body_len, label);
      if(t4999.out_len == expect_body_len)
        verify_memory(t4999.out, expect_body, (int)expect_body_len);
    }
  }

  Curl_protocol_mqtt.done(data, result, FALSE);
  Curl_hash_destroy(&conn.meta_hash);
  data->conn = NULL;
  data->state.up.path = NULL;
  curl_easy_cleanup(easy);
}
#endif

static CURLcode test_unit4999(const char *arg)
{
#ifndef CURL_DISABLE_MQTT
  static const unsigned char connack_ok[] = { 0x20, 0x02, 0x00, 0x00 };
  static const unsigned char connack_bad_flags[] = { 0x21, 0x02, 0x00, 0x00 };
  static const unsigned char connack_publish[] = { 0x30, 0x02, 0x00, 0x00 };
  static const unsigned char connack_unknown[] = { 0xff, 0x02, 0x00, 0x00 };
  static const unsigned char suback_ok[] = { 0x90, 0x03, 0x00, 0x01, 0x00 };
  static const unsigned char publish_ok[] = {
    0x30, 0x0c,
    0x00, 0x05, 't', 'o', 'p', 'i', 'c',
    'h', 'e', 'l', 'l', 'o'
  };
  static const unsigned char pingresp_ok[] = { 0xd0, 0x00 };
  static const unsigned char disconnect_ok[] = { 0xe0, 0x00 };
  static const unsigned char zero_connack[] = { 0x20, 0x00 };
  static const unsigned char zero_publish[] = { 0x30, 0x00 };
  static const unsigned char zero_suback[] = { 0x90, 0x00 };
  static const unsigned char zero_unknown[] = { 0x00, 0x00 };
  static const unsigned char expected_body[] = {
    0x00, 0x05, 't', 'o', 'p', 'i', 'c',
    'h', 'e', 'l', 'l', 'o'
  };
  static const struct t4999_chunk valid_flow[] = {
    { connack_ok, sizeof(connack_ok) },
    { suback_ok, sizeof(suback_ok) },
    { publish_ok, sizeof(publish_ok) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };
  static const struct t4999_chunk bad_flags_flow[] = {
    { connack_bad_flags, sizeof(connack_bad_flags) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };
  static const struct t4999_chunk bad_type_publish[] = {
    { connack_publish, sizeof(connack_publish) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };
  static const struct t4999_chunk bad_type_unknown[] = {
    { connack_unknown, sizeof(connack_unknown) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };
  static const struct t4999_chunk zero_connack_flow[] = {
    { zero_connack, sizeof(zero_connack) },
    { connack_ok, sizeof(connack_ok) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };
  static const struct t4999_chunk zero_publish_flow[] = {
    { connack_ok, sizeof(connack_ok) },
    { suback_ok, sizeof(suback_ok) },
    { zero_publish, sizeof(zero_publish) },
    { publish_ok, sizeof(publish_ok) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };
  static const struct t4999_chunk zero_suback_flow[] = {
    { connack_ok, sizeof(connack_ok) },
    { zero_suback, sizeof(zero_suback) },
    { suback_ok, sizeof(suback_ok) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };
  static const struct t4999_chunk zero_unknown_flow[] = {
    { connack_ok, sizeof(connack_ok) },
    { suback_ok, sizeof(suback_ok) },
    { zero_unknown, sizeof(zero_unknown) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };
  static const struct t4999_chunk pingresp_preserves_state[] = {
    { pingresp_ok, sizeof(pingresp_ok) },
    { connack_ok, sizeof(connack_ok) },
    { suback_ok, sizeof(suback_ok) },
    { pingresp_ok, sizeof(pingresp_ok) },
    { publish_ok, sizeof(publish_ok) },
    { disconnect_ok, sizeof(disconnect_ok) }
  };

  UNITTEST_BEGIN(t4999_setup())

  t4999_run_case("valid CONNACK flow should succeed",
                 valid_flow, CURL_ARRAYSIZE(valid_flow),
                 CURLE_OK, TRUE, expected_body, sizeof(expected_body));
  t4999_run_case("CONNACK with non-zero reserved flags must fail",
                 bad_flags_flow, CURL_ARRAYSIZE(bad_flags_flow),
                 CURLE_WEIRD_SERVER_REPLY, FALSE, NULL, 0);
  t4999_run_case("PUBLISH packet in place of CONNACK must fail",
                 bad_type_publish, CURL_ARRAYSIZE(bad_type_publish),
                 CURLE_WEIRD_SERVER_REPLY, FALSE, NULL, 0);
  t4999_run_case("unknown packet type in place of CONNACK must fail",
                 bad_type_unknown, CURL_ARRAYSIZE(bad_type_unknown),
                 CURLE_WEIRD_SERVER_REPLY, FALSE, NULL, 0);
  t4999_run_case("zero-length CONNACK must fail",
                 zero_connack_flow, CURL_ARRAYSIZE(zero_connack_flow),
                 CURLE_WEIRD_SERVER_REPLY, FALSE, NULL, 0);
  t4999_run_case("zero-length PUBLISH must fail",
                 zero_publish_flow, CURL_ARRAYSIZE(zero_publish_flow),
                 CURLE_WEIRD_SERVER_REPLY, FALSE, NULL, 0);
  t4999_run_case("zero-length SUBACK must fail",
                 zero_suback_flow, CURL_ARRAYSIZE(zero_suback_flow),
                 CURLE_WEIRD_SERVER_REPLY, FALSE, NULL, 0);
  t4999_run_case("zero-length unknown packet must fail",
                 zero_unknown_flow, CURL_ARRAYSIZE(zero_unknown_flow),
                 CURLE_WEIRD_SERVER_REPLY, FALSE, NULL, 0);
  t4999_run_case("PINGRESP before CONNACK must preserve nextstate",
                 pingresp_preserves_state,
                 CURL_ARRAYSIZE(pingresp_preserves_state),
                 CURLE_OK, TRUE, expected_body, sizeof(expected_body));

  UNITTEST_END(t4999_stop())
#else
  (void)arg;
  return CURLE_OK;
#endif
}
