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

/* A silly LDAPv3/v2 test server speaking RFC 4511 ASN.1 BER over TCP.
 *
 * Reads per-test directives from FILE (set with --config) on each client
 * connection, loads directory entries from <reply><data> via test2fopen(),
 * and logs a readable protocol transcript to <logdir>/server.input.
 */

#define LDAPD_REQUEST_DUMP "server.input"
#define LDAPD_MAX_PDU      (1024 * 1024)
#define LDAPD_MAX_DEPTH    32

/* ASN.1 BER Universal tags */
#define LDAPD_TAG_BOOL     0x01
#define LDAPD_TAG_INT      0x02
#define LDAPD_TAG_OCTET    0x04
#define LDAPD_TAG_ENUM     0x0a
#define LDAPD_TAG_SEQ      0x30
#define LDAPD_TAG_SET      0x31

/* RFC 4511 LDAP protocolOp APPLICATION tags */
#define LDAPD_OP_BIND_REQ       0x60
#define LDAPD_OP_BIND_RESP      0x61
#define LDAPD_OP_UNBIND_REQ     0x42
#define LDAPD_OP_SEARCH_REQ     0x63
#define LDAPD_OP_SEARCH_ENTRY   0x64
#define LDAPD_OP_SEARCH_DONE    0x65
#define LDAPD_OP_SEARCH_REF     0x73
#define LDAPD_OP_ABANDON_REQ    0x50
#define LDAPD_OP_EXT_REQ        0x77
#define LDAPD_OP_EXT_RESP       0x78

/* Context-specific response field tags */
#define LDAPD_TAG_SASL_CREDS    0x87
#define LDAPD_TAG_EXT_RESP_NAME 0x8a

/* BindRequest authentication CHOICE tags */
#define LDAPD_AUTH_SIMPLE       0x80
#define LDAPD_AUTH_SASL         0xa3

/* LDAP result codes */
#define LDAPD_RC_SUCCESS             0
#define LDAPD_RC_PROTOCOL_ERROR      2
#define LDAPD_RC_INVALID_CREDENTIALS 49
#define LDAPD_RC_UNWILLING           53

#define LDAPD_MAX_SASL_MECHS    8
#define LDAPD_MAX_SASL_STEPS    8

struct ldapd_buf {
  unsigned char *data;
  size_t len;
  size_t cap;
};

struct ldapd_ber {
  const unsigned char *p;
  size_t left;
};

struct ldapd_val {
  unsigned char *data;
  size_t len;
};

struct ldapd_attr {
  char *name;
  size_t name_len;
  struct ldapd_val *vals;
  size_t nvals;
};

struct ldapd_entry {
  unsigned char *dn;
  size_t dn_len;
  struct ldapd_attr *attrs;
  size_t nattrs;
};

struct ldapd_sasl_step {
  int rc;
  bool has_creds;
  char creds_b64[256];
};

struct ldapd_conn_state {
  size_t sasl_step_idx;
};

struct ldapd_config {
  long testnum;
  int bind_result;
  char bind_diag[128];
  int bind_v3_error;
  bool require_bind;
  char req_dn[128];
  char req_pass[128];
  int search_result;
  char search_diag[128];
  int starttls_result;
  char starttls_diag[128];
  bool close_after_bind;
  bool close_mid_search;
  bool no_search_done;
  long delay_ms;
  char sasl_mechs[LDAPD_MAX_SASL_MECHS][32];
  size_t nsasl_mechs;
  struct ldapd_sasl_step sasl_steps[LDAPD_MAX_SASL_STEPS];
  size_t nsasl_steps;
  long send_unsolicited;
  char send_referral[256];
  char bad_attr_b64[256];
  char send_raw_hex[512];
};

static struct ldapd_config ldapd_cfg;

static void ldapd_buf_init(struct ldapd_buf *b)
{
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
}

static void ldapd_buf_free(struct ldapd_buf *b)
{
  free(b->data);
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
}

static bool ldapd_buf_reserve(struct ldapd_buf *b, size_t extra)
{
  size_t need;
  size_t newcap;
  unsigned char *nb;

  if(extra > (size_t)-1 - b->len)
    return FALSE;
  need = b->len + extra;
  if(need <= b->cap)
    return TRUE;
  newcap = b->cap ? b->cap : 64;
  while(newcap < need) {
    if(newcap > ((size_t)-1) / 2) {
      newcap = need;
      break;
    }
    newcap *= 2;
  }
  nb = realloc(b->data, newcap);
  if(!nb)
    return FALSE;
  b->data = nb;
  b->cap = newcap;
  return TRUE;
}

static bool ldapd_buf_append(struct ldapd_buf *b,
                             const void *src, size_t len)
{
  if(!len)
    return TRUE;
  if(!ldapd_buf_reserve(b, len))
    return FALSE;
  memcpy(b->data + b->len, src, len);
  b->len += len;
  return TRUE;
}

static bool ldapd_buf_append_byte(struct ldapd_buf *b, unsigned char c)
{
  return ldapd_buf_append(b, &c, 1);
}

static bool ldapd_buf_append_str(struct ldapd_buf *b, const char *s)
{
  return ldapd_buf_append(b, s, strlen(s));
}

/* BER reader helpers */

static bool ldapd_ber_read_tlv(struct ldapd_ber *b,
                               unsigned char *tag,
                               struct ldapd_ber *val)
{
  unsigned char lenb;
  size_t vlen = 0;

  if(b->left < 2)
    return FALSE;
  *tag = b->p[0];
  /* high-tag-number form is not used in RFC 4511 */
  if((*tag & 0x1f) == 0x1f)
    return FALSE;
  lenb = b->p[1];
  b->p += 2;
  b->left -= 2;

  if(!(lenb & 0x80)) {
    vlen = lenb;
  }
  else {
    size_t n = (size_t)(lenb & 0x7f);
    size_t i;
    if(!n || n > 4 || n > b->left)
      return FALSE;
    for(i = 0; i < n; i++) {
      vlen = (vlen << 8) | b->p[i];
    }
    b->p += n;
    b->left -= n;
  }

  if(vlen > b->left)
    return FALSE;
  val->p = b->p;
  val->left = vlen;
  b->p += vlen;
  b->left -= vlen;
  return TRUE;
}

static bool ldapd_ber_read_int(struct ldapd_ber *b,
                               unsigned char expected_tag,
                               long *out)
{
  unsigned char tag;
  struct ldapd_ber val;
  size_t i;
  unsigned long acc;

  if(!ldapd_ber_read_tlv(b, &tag, &val))
    return FALSE;
  if(tag != expected_tag || val.left < 1 || val.left > sizeof(long))
    return FALSE;

  acc = (val.p[0] & 0x80) ? ~0UL : 0UL;
  for(i = 0; i < val.left; i++)
    acc = (acc << 8) | val.p[i];
  *out = (long)acc;
  return TRUE;
}

static bool ldapd_ber_read_bool(struct ldapd_ber *b, bool *out)
{
  unsigned char tag;
  struct ldapd_ber val;

  if(!ldapd_ber_read_tlv(b, &tag, &val))
    return FALSE;
  if(tag != LDAPD_TAG_BOOL || val.left != 1)
    return FALSE;
  *out = (val.p[0] != 0);
  return TRUE;
}

static bool ldapd_ber_read_bytes(struct ldapd_ber *b,
                                 unsigned char expected_tag,
                                 const unsigned char **ptr,
                                 size_t *len)
{
  unsigned char tag;
  struct ldapd_ber val;

  if(!ldapd_ber_read_tlv(b, &tag, &val))
    return FALSE;
  if(tag != expected_tag)
    return FALSE;
  *ptr = val.p;
  *len = val.left;
  return TRUE;
}

#define TAG_AND             0xa0
#define TAG_OR              0xa1
#define TAG_NOT             0xa2
#define TAG_EQUALITYMATCH   0xa3
#define TAG_SUBSTRINGS      0xa4
#define TAG_GREATEROREQUAL  0xa5
#define TAG_LESSOREQUAL     0xa6
#define TAG_APPROXMATCH     0xa8
#define TAG_EXTENSIBLEMATCH 0xa9
#define TAG_PRESENT         0x87

static bool ldapd_decode_filter(struct ldapd_ber *b,
                                struct ldapd_buf *out,
                                int depth)
{
  unsigned char tag;
  struct ldapd_ber val;

  if(depth > LDAPD_MAX_DEPTH)
    return FALSE;
  if(!ldapd_ber_read_tlv(b, &tag, &val))
    return FALSE;

  switch(tag) {
  case TAG_AND:
  case TAG_OR:
  case TAG_NOT:
    if(!ldapd_buf_append_byte(out, '(') ||
       !ldapd_buf_append_byte(out,
                              (unsigned char)
                              (tag == TAG_AND ? '&' :
                               (tag == TAG_OR ? '|' : '!'))))
      return FALSE;
    while(val.left > 0) {
      if(!ldapd_decode_filter(&val, out, depth + 1))
        return FALSE;
    }
    return ldapd_buf_append_byte(out, ')');

  case TAG_EQUALITYMATCH:
  case TAG_GREATEROREQUAL:
  case TAG_LESSOREQUAL:
  case TAG_APPROXMATCH:
  {
    const unsigned char *attr;
    const unsigned char *aval;
    size_t alen;
    size_t vlen;
    const char *op = "=";

    if(tag == TAG_GREATEROREQUAL)
      op = ">=";
    else if(tag == TAG_LESSOREQUAL)
      op = "<=";
    else if(tag == TAG_APPROXMATCH)
      op = "~=";

    if(!ldapd_ber_read_bytes(&val, LDAPD_TAG_OCTET, &attr, &alen) ||
       !ldapd_ber_read_bytes(&val, LDAPD_TAG_OCTET, &aval, &vlen))
      return FALSE;
    return ldapd_buf_append_byte(out, '(') &&
      ldapd_buf_append(out, attr, alen) &&
      ldapd_buf_append_str(out, op) &&
      ldapd_buf_append(out, aval, vlen) &&
      ldapd_buf_append_byte(out, ')');
  }

  case TAG_SUBSTRINGS:
  {
    const unsigned char *attr;
    size_t alen;
    unsigned char stag;
    struct ldapd_ber seq;
    bool need_star = TRUE;

    if(!ldapd_ber_read_bytes(&val, LDAPD_TAG_OCTET, &attr, &alen) ||
       !ldapd_ber_read_tlv(&val, &stag, &seq) || stag != LDAPD_TAG_SEQ)
      return FALSE;
    if(!ldapd_buf_append_byte(out, '(') ||
       !ldapd_buf_append(out, attr, alen) ||
       !ldapd_buf_append_byte(out, '='))
      return FALSE;
    while(seq.left > 0) {
      unsigned char ptag;
      struct ldapd_ber part;
      if(!ldapd_ber_read_tlv(&seq, &ptag, &part))
        return FALSE;
      if(ptag == 0x80) { /* initial */
        if(!ldapd_buf_append(out, part.p, part.left) ||
           !ldapd_buf_append_byte(out, '*'))
          return FALSE;
        need_star = FALSE;
      }
      else if(ptag == 0x81) { /* any */
        if(need_star && !ldapd_buf_append_byte(out, '*'))
          return FALSE;
        if(!ldapd_buf_append(out, part.p, part.left) ||
           !ldapd_buf_append_byte(out, '*'))
          return FALSE;
        need_star = FALSE;
      }
      else if(ptag == 0x82) { /* final */
        if(need_star && !ldapd_buf_append_byte(out, '*'))
          return FALSE;
        if(!ldapd_buf_append(out, part.p, part.left))
          return FALSE;
        need_star = FALSE;
      }
    }
    return ldapd_buf_append_byte(out, ')');
  }

  case TAG_PRESENT:
    return ldapd_buf_append_byte(out, '(') &&
      ldapd_buf_append(out, val.p, val.left) &&
      ldapd_buf_append_str(out, "=*)");

  case TAG_EXTENSIBLEMATCH:
    return ldapd_buf_append_str(out, "(extensible)");

  default:
    return ldapd_buf_append_str(out, "(unknown)");
  }
}

/* BER writer helpers */

static bool ldapd_ber_write_len(struct ldapd_buf *out, size_t len)
{
  if(len < 0x80)
    return ldapd_buf_append_byte(out, (unsigned char)len);
  else if(len <= 0xff) {
    unsigned char tmp[2];
    tmp[0] = 0x81;
    tmp[1] = (unsigned char)len;
    return ldapd_buf_append(out, tmp, 2);
  }
  else if(len <= 0xffff) {
    unsigned char tmp[3];
    tmp[0] = 0x82;
    tmp[1] = (unsigned char)((len >> 8) & 0xff);
    tmp[2] = (unsigned char)(len & 0xff);
    return ldapd_buf_append(out, tmp, 3);
  }
  else if(len <= 0xffffff) {
    unsigned char tmp[4];
    tmp[0] = 0x83;
    tmp[1] = (unsigned char)((len >> 16) & 0xff);
    tmp[2] = (unsigned char)((len >> 8) & 0xff);
    tmp[3] = (unsigned char)(len & 0xff);
    return ldapd_buf_append(out, tmp, 4);
  }
  else {
    unsigned char tmp[5];
    tmp[0] = 0x84;
    tmp[1] = (unsigned char)((len >> 24) & 0xff);
    tmp[2] = (unsigned char)((len >> 16) & 0xff);
    tmp[3] = (unsigned char)((len >> 8) & 0xff);
    tmp[4] = (unsigned char)(len & 0xff);
    return ldapd_buf_append(out, tmp, 5);
  }
}

static bool ldapd_ber_write_tlv(struct ldapd_buf *out,
                                unsigned char tag,
                                const unsigned char *data,
                                size_t len)
{
  return ldapd_buf_append_byte(out, tag) &&
    ldapd_ber_write_len(out, len) &&
    ldapd_buf_append(out, data, len);
}

static bool ldapd_ber_write_int(struct ldapd_buf *out,
                                unsigned char tag,
                                long val)
{
  unsigned char tmp[sizeof(long) + 1];
  size_t n = 0;
  unsigned long u = (unsigned long)val;
  size_t i;

  /* encode minimal big-endian two's-complement bytes */
  if(val >= 0) {
    do {
      tmp[sizeof(tmp) - 1 - n] = (unsigned char)(u & 0xff);
      u >>= 8;
      n++;
    } while(u > 0);
    if(tmp[sizeof(tmp) - n] & 0x80) {
      tmp[sizeof(tmp) - 1 - n] = 0x00;
      n++;
    }
  }
  else {
    /* unsigned representation of two's-complement negative value */
    unsigned long neg = ~u;
    do {
      tmp[sizeof(tmp) - 1 - n] = (unsigned char)(u & 0xff);
      u >>= 8;
      neg >>= 8;
      n++;
    } while(neg > 0 || !(tmp[sizeof(tmp) - n] & 0x80));
  }

  i = sizeof(tmp) - n;
  return ldapd_ber_write_tlv(out, tag, &tmp[i], n);
}

static bool ldapd_ber_write_str(struct ldapd_buf *out,
                                unsigned char tag,
                                const char *s)
{
  return ldapd_ber_write_tlv(out, tag, (const unsigned char *)s, strlen(s));
}

/* Socket I/O helpers */

static bool ldapd_writeall(curl_socket_t fd,
                           const unsigned char *buf,
                           size_t len)
{
  size_t sent = 0;
  while(sent < len) {
    ssize_t rc = swrite(fd, buf + sent, len - sent);
    if(rc <= 0) {
      if(rc < 0 && SOCKERRNO == SOCKEINTR && !got_exit_signal)
        continue;
      return FALSE;
    }
    sent += (size_t)rc;
  }
  return TRUE;
}

/* Check if buf[0..len) begins with a complete BER-framed LDAPMessage.
 * Returns 1 if complete (*pdulen set), 0 if more bytes needed, -1 on error. */
static int ldapd_try_frame_pdu(const unsigned char *buf,
                               size_t len,
                               size_t *pdulen)
{
  size_t hdrlen = 2;
  size_t bodylen = 0;

  if(len < 2)
    return 0;

  if(!(buf[1] & 0x80)) {
    bodylen = buf[1];
  }
  else {
    size_t n = (size_t)(buf[1] & 0x7f);
    size_t i;
    if(!n || n > 4) {
      logmsg("ldapd: invalid BER length octet 0x%02x", buf[1]);
      return -1;
    }
    if(len < 2 + n)
      return 0;
    hdrlen = 2 + n;
    for(i = 0; i < n; i++)
      bodylen = (bodylen << 8) | buf[2 + i];
  }

  if(bodylen > LDAPD_MAX_PDU) {
    logmsg("ldapd: PDU too large (%lu bytes)", (unsigned long)bodylen);
    return -1;
  }

  if(len < hdrlen + bodylen)
    return 0;

  *pdulen = hdrlen + bodylen;
  return 1;
}

static bool ldapd_send_message(curl_socket_t fd,
                               long msgid,
                               unsigned char op_tag,
                               const struct ldapd_buf *op_body)
{
  struct ldapd_buf inner;
  struct ldapd_buf msg;
  bool ok = FALSE;

  ldapd_buf_init(&inner);
  ldapd_buf_init(&msg);

  if(ldapd_ber_write_int(&inner, LDAPD_TAG_INT, msgid) &&
     ldapd_ber_write_tlv(&inner, op_tag, op_body->data, op_body->len) &&
     ldapd_ber_write_tlv(&msg, LDAPD_TAG_SEQ, inner.data, inner.len)) {
    ok = ldapd_writeall(fd, msg.data, msg.len);
    if(ok) {
      logmsg("WROTE %lu bytes (op 0x%02x, msgid %ld)",
             (unsigned long)msg.len, op_tag, msgid);
      loghex(msg.data, (ssize_t)msg.len);
    }
  }

  ldapd_buf_free(&inner);
  ldapd_buf_free(&msg);
  return ok;
}

static bool ldapd_send_result_extra(curl_socket_t fd,
                                    long msgid,
                                    unsigned char op_tag,
                                    int result_code,
                                    const char *matched_dn,
                                    const char *diag_msg,
                                    unsigned char extra_tag,
                                    const unsigned char *extra_data,
                                    size_t extra_len)
{
  struct ldapd_buf body;
  bool ok = FALSE;

  ldapd_buf_init(&body);
  if(ldapd_ber_write_int(&body, LDAPD_TAG_ENUM, result_code) &&
     ldapd_ber_write_str(&body, LDAPD_TAG_OCTET,
                         matched_dn ? matched_dn : "") &&
     ldapd_ber_write_str(&body, LDAPD_TAG_OCTET,
                         diag_msg ? diag_msg : "")) {
    if(!extra_tag ||
       ldapd_ber_write_tlv(&body, extra_tag, extra_data, extra_len)) {
      ok = ldapd_send_message(fd, msgid, op_tag, &body);
    }
  }
  ldapd_buf_free(&body);
  return ok;
}

static bool ldapd_send_result(curl_socket_t fd,
                              long msgid,
                              unsigned char op_tag,
                              int result_code,
                              const char *matched_dn,
                              const char *diag_msg)
{
  return ldapd_send_result_extra(fd, msgid, op_tag, result_code,
                                 matched_dn, diag_msg, 0, NULL, 0);
}

static bool ldapd_send_unsolicited(curl_socket_t fd)
{
  /* Use a generic unsolicited OID (not Notice of Disconnection .20036) so
     clients queue/discard it rather than dropping the connection. */
  static const char oid[] = "1.2.3.4.5.6";
  return ldapd_send_result_extra(fd, 0, LDAPD_OP_EXT_RESP,
                                 LDAPD_RC_SUCCESS, "", "",
                                 LDAPD_TAG_EXT_RESP_NAME,
                                 (const unsigned char *)oid,
                                 sizeof(oid) - 1);
}

static bool ldapd_send_referral(curl_socket_t fd,
                                long msgid,
                                const char *uri)
{
  struct ldapd_buf body;
  bool ok = FALSE;

  ldapd_buf_init(&body);
  if(ldapd_ber_write_str(&body, LDAPD_TAG_OCTET, uri))
    ok = ldapd_send_message(fd, msgid, LDAPD_OP_SEARCH_REF, &body);
  ldapd_buf_free(&body);
  return ok;
}

static int ldapd_hexval(char c)
{
  if(c >= '0' && c <= '9')
    return c - '0';
  if(c >= 'a' && c <= 'f')
    return 10 + (c - 'a');
  if(c >= 'A' && c <= 'F')
    return 10 + (c - 'A');
  return -1;
}

static bool ldapd_send_raw_hex(curl_socket_t fd, const char *hex)
{
  struct ldapd_buf raw;
  const char *p = hex;
  bool ok = FALSE;

  ldapd_buf_init(&raw);
  while(*p) {
    int hi;
    int lo;
    while(*p == ' ' || *p == '\t')
      p++;
    if(!*p)
      break;
    hi = ldapd_hexval(p[0]);
    lo = p[1] ? ldapd_hexval(p[1]) : -1;
    if(hi < 0 || lo < 0)
      goto done;
    if(!ldapd_buf_append_byte(&raw, (unsigned char)((hi << 4) | lo)))
      goto done;
    p += 2;
  }
  if(raw.len > 0) {
    ok = ldapd_writeall(fd, raw.data, raw.len);
    if(ok) {
      logmsg("WROTE %lu raw hex bytes", (unsigned long)raw.len);
      loghex(raw.data, (ssize_t)raw.len);
    }
  }
done:
  ldapd_buf_free(&raw);
  return ok;
}

static bool ldapd_send_search_entry(curl_socket_t fd,
                                    long msgid,
                                    const struct ldapd_entry *e)
{
  struct ldapd_buf body;
  struct ldapd_buf attrlist;
  size_t i;
  bool ok = FALSE;

  ldapd_buf_init(&body);
  ldapd_buf_init(&attrlist);

  for(i = 0; i < e->nattrs; i++) {
    const struct ldapd_attr *a = &e->attrs[i];
    struct ldapd_buf valset;
    struct ldapd_buf attrseq;
    size_t j;
    bool aok = TRUE;

    ldapd_buf_init(&valset);
    ldapd_buf_init(&attrseq);

    for(j = 0; j < a->nvals; j++) {
      if(!ldapd_ber_write_tlv(&valset, LDAPD_TAG_OCTET,
                              a->vals[j].data, a->vals[j].len)) {
        aok = FALSE;
        break;
      }
    }
    if(aok) {
      aok = ldapd_ber_write_tlv(&attrseq, LDAPD_TAG_OCTET,
                                (const unsigned char *)a->name,
                                a->name_len) &&
        ldapd_ber_write_tlv(&attrseq, LDAPD_TAG_SET,
                            valset.data, valset.len) &&
        ldapd_ber_write_tlv(&attrlist, LDAPD_TAG_SEQ,
                            attrseq.data, attrseq.len);
    }
    ldapd_buf_free(&valset);
    ldapd_buf_free(&attrseq);
    if(!aok)
      goto fail;
  }

  if(ldapd_ber_write_tlv(&body, LDAPD_TAG_OCTET, e->dn, e->dn_len) &&
     ldapd_ber_write_tlv(&body, LDAPD_TAG_SEQ,
                         attrlist.data, attrlist.len)) {
    ok = ldapd_send_message(fd, msgid, LDAPD_OP_SEARCH_ENTRY, &body);
  }

fail:
  ldapd_buf_free(&attrlist);
  ldapd_buf_free(&body);
  return ok;
}

/* Entry memory management and LDIF-like <reply><data> parser */

static void ldapd_free_entry_contents(struct ldapd_entry *e)
{
  size_t j;
  free(e->dn);
  for(j = 0; j < e->nattrs; j++) {
    size_t k;
    free(e->attrs[j].name);
    for(k = 0; k < e->attrs[j].nvals; k++)
      free(e->attrs[j].vals[k].data);
    free(e->attrs[j].vals);
  }
  free(e->attrs);
}

static void ldapd_free_entries(struct ldapd_entry *entries, size_t nentries)
{
  size_t i;
  for(i = 0; i < nentries; i++)
    ldapd_free_entry_contents(&entries[i]);
  free(entries);
}

static bool ldapd_entry_add_attr(struct ldapd_entry *e,
                                 const char *name, size_t name_len,
                                 const unsigned char *val, size_t val_len)
{
  size_t i;
  struct ldapd_attr *a = NULL;
  struct ldapd_val *nv;
  unsigned char *copy = NULL;

  for(i = 0; i < e->nattrs; i++) {
    if(e->attrs[i].name_len == name_len &&
       !memcmp(e->attrs[i].name, name, name_len)) {
      a = &e->attrs[i];
      break;
    }
  }

  if(!a) {
    struct ldapd_attr *na = realloc(e->attrs,
                                    (e->nattrs + 1) * sizeof(*na));
    if(!na)
      return FALSE;
    e->attrs = na;
    a = &e->attrs[e->nattrs];
    a->name = malloc(name_len + 1);
    if(!a->name)
      return FALSE;
    memcpy(a->name, name, name_len);
    a->name[name_len] = '\0';
    a->name_len = name_len;
    a->vals = NULL;
    a->nvals = 0;
    e->nattrs++;
  }

  nv = realloc(a->vals, (a->nvals + 1) * sizeof(*nv));
  if(!nv)
    return FALSE;
  a->vals = nv;
  if(val_len > 0) {
    copy = malloc(val_len);
    if(!copy)
      return FALSE;
    memcpy(copy, val, val_len);
  }
  a->vals[a->nvals].data = copy;
  a->vals[a->nvals].len = val_len;
  a->nvals++;
  return TRUE;
}

static bool ldapd_parse_entries(const char *raw, size_t rawlen,
                                struct ldapd_entry **out_entries,
                                size_t *out_nentries)
{
  const char *p = raw;
  const char *end = raw + rawlen;
  struct ldapd_entry *entries = NULL;
  size_t nentries = 0;
  struct ldapd_entry *cur = NULL;

  *out_entries = NULL;
  *out_nentries = 0;

  while(p < end) {
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    const char *line_end = nl ? nl : end;
    size_t linelen = (size_t)(line_end - p);
    const char *colon;
    bool is_b64 = FALSE;
    const char *valstart;
    size_t vallen;
    unsigned char *decoded = NULL;
    size_t dec_len = 0;
    const unsigned char *final_val;
    size_t final_len;

    if(linelen > 0 && p[linelen - 1] == '\r')
      linelen--;

    if(linelen == 0) {
      cur = NULL;
      p = nl ? nl + 1 : end;
      continue;
    }
    if(p[0] == '#') {
      p = nl ? nl + 1 : end;
      continue;
    }

    colon = memchr(p, ':', linelen);
    if(!colon || colon == p) {
      p = nl ? nl + 1 : end;
      continue;
    }

    valstart = colon + 1;
    if(valstart < p + linelen && *valstart == ':') {
      is_b64 = TRUE;
      valstart++;
    }
    if(valstart < p + linelen && *valstart == ' ')
      valstart++;
    vallen = (size_t)((p + linelen) - valstart);

    if(is_b64) {
      char *tmp = malloc(vallen + 1);
      CURLcode cres;
      if(!tmp)
        goto fail;
      if(vallen)
        memcpy(tmp, valstart, vallen);
      tmp[vallen] = '\0';
      cres = curlx_base64_decode(tmp, &decoded, &dec_len);
      free(tmp);
      if(cres) {
        logmsg("ldapd: invalid base64 in entry data");
        goto fail;
      }
      final_val = decoded;
      final_len = dec_len;
    }
    else {
      final_val = (const unsigned char *)valstart;
      final_len = vallen;
    }

    if((size_t)(colon - p) == 2 && !CURL_STRNICMP(p, "dn", 2)) {
      struct ldapd_entry *ne = realloc(entries,
                                       (nentries + 1) * sizeof(*ne));
      if(!ne) {
        free(decoded);
        goto fail;
      }
      entries = ne;
      cur = &entries[nentries];
      memset(cur, 0, sizeof(*cur));
      if(final_len > 0) {
        cur->dn = malloc(final_len);
        if(!cur->dn) {
          free(decoded);
          goto fail;
        }
        memcpy(cur->dn, final_val, final_len);
      }
      cur->dn_len = final_len;
      nentries++;
    }
    else if(cur) {
      if(!ldapd_entry_add_attr(cur, p, (size_t)(colon - p),
                               final_val, final_len)) {
        free(decoded);
        goto fail;
      }
    }

    free(decoded);
    p = nl ? nl + 1 : end;
  }

  *out_entries = entries;
  *out_nentries = nentries;
  return TRUE;

fail:
  ldapd_free_entries(entries, nentries);
  return FALSE;
}

/* Config parser (server.cmd) */

static void ldapd_resetdefaults(void)
{
  memset(&ldapd_cfg, 0, sizeof(ldapd_cfg));
  ldapd_cfg.bind_result = LDAPD_RC_SUCCESS;
  ldapd_cfg.bind_v3_error = -1;
  ldapd_cfg.search_result = LDAPD_RC_SUCCESS;
  ldapd_cfg.starttls_result = LDAPD_RC_PROTOCOL_ERROR;
}

static void ldapd_getconfig(void)
{
  FILE *fp;
  ldapd_resetdefaults();
  if(!configfile)
    return;
  fp = curlx_fopen(configfile, FOPEN_READTEXT);
  if(!fp) {
    logmsg("ldapd: no config file '%s'", configfile);
    return;
  }

  logmsg("ldapd: parse config file %s", configfile);
  {
    char buffer[512];
    while(fgets(buffer, sizeof(buffer), fp)) {
      char key[64];
      char val1[128];
      char val2[128];
      const char *pval;
      curl_off_t num;
      size_t blen = strlen(buffer);
      int n;

      while(blen > 0 &&
            (buffer[blen - 1] == '\n' || buffer[blen - 1] == '\r'))
        buffer[--blen] = '\0';

      n = sscanf(buffer, "%63s %127s %127s", key, val1, val2);
      if(n < 1)
        continue;

      if(!strcmp(key, "Testnum") && n >= 2) {
        pval = val1;
        if(!curlx_str_number(&pval, &num, INT_MAX)) {
          ldapd_cfg.testnum = (long)num;
          logmsg("ldapd: testnum = %ld", ldapd_cfg.testnum);
        }
      }
      else if(!strcmp(key, "bind-result") && n >= 2) {
        pval = val1;
        if(!curlx_str_number(&pval, &num, 127)) {
          ldapd_cfg.bind_result = (int)num;
          if(n >= 3)
            curlx_strcopy(ldapd_cfg.bind_diag, sizeof(ldapd_cfg.bind_diag),
                          val2, strlen(val2));
          logmsg("ldapd: bind-result = %d", ldapd_cfg.bind_result);
        }
      }
      else if(!strcmp(key, "bind-v3-error") && n >= 2) {
        pval = val1;
        if(!curlx_str_number(&pval, &num, 127)) {
          ldapd_cfg.bind_v3_error = (int)num;
          logmsg("ldapd: bind-v3-error = %d", ldapd_cfg.bind_v3_error);
        }
      }
      else if(!strcmp(key, "require-bind") && n >= 3) {
        ldapd_cfg.require_bind = TRUE;
        curlx_strcopy(ldapd_cfg.req_dn, sizeof(ldapd_cfg.req_dn),
                      val1, strlen(val1));
        curlx_strcopy(ldapd_cfg.req_pass, sizeof(ldapd_cfg.req_pass),
                      val2, strlen(val2));
        logmsg("ldapd: require-bind dn=%s", ldapd_cfg.req_dn);
      }
      else if(!strcmp(key, "search-result") && n >= 2) {
        pval = val1;
        if(!curlx_str_number(&pval, &num, 127)) {
          ldapd_cfg.search_result = (int)num;
          if(n >= 3)
            curlx_strcopy(ldapd_cfg.search_diag, sizeof(ldapd_cfg.search_diag),
                          val2, strlen(val2));
          logmsg("ldapd: search-result = %d", ldapd_cfg.search_result);
        }
      }
      else if(!strcmp(key, "starttls-result") && n >= 2) {
        pval = val1;
        if(!curlx_str_number(&pval, &num, 127)) {
          ldapd_cfg.starttls_result = (int)num;
          if(n >= 3)
            curlx_strcopy(ldapd_cfg.starttls_diag,
                          sizeof(ldapd_cfg.starttls_diag),
                          val2, strlen(val2));
          logmsg("ldapd: starttls-result = %d", ldapd_cfg.starttls_result);
        }
      }
      else if(!strcmp(key, "close-after-bind")) {
        ldapd_cfg.close_after_bind = TRUE;
        logmsg("ldapd: close-after-bind set");
      }
      else if(!strcmp(key, "close-mid-search")) {
        ldapd_cfg.close_mid_search = TRUE;
        logmsg("ldapd: close-mid-search set");
      }
      else if(!strcmp(key, "no-search-done")) {
        ldapd_cfg.no_search_done = TRUE;
        logmsg("ldapd: no-search-done set");
      }
      else if(!strcmp(key, "delay-ms") && n >= 2) {
        pval = val1;
        if(!curlx_str_number(&pval, &num, 60000)) {
          ldapd_cfg.delay_ms = (long)num;
          logmsg("ldapd: delay-ms = %ld", ldapd_cfg.delay_ms);
        }
      }
      else if(!strcmp(key, "sasl-mechs")) {
        const char *mp = buffer + strlen(key);
        while(*mp && ldapd_cfg.nsasl_mechs < LDAPD_MAX_SASL_MECHS) {
          size_t mlen = 0;
          while(*mp == ' ' || *mp == '\t')
            mp++;
          if(!*mp)
            break;
          while(mp[mlen] && mp[mlen] != ' ' && mp[mlen] != '\t')
            mlen++;
          if(mlen > 0 && mlen < sizeof(ldapd_cfg.sasl_mechs[0])) {
            curlx_strcopy(ldapd_cfg.sasl_mechs[ldapd_cfg.nsasl_mechs],
                          sizeof(ldapd_cfg.sasl_mechs[0]), mp, mlen);
            ldapd_cfg.nsasl_mechs++;
          }
          mp += mlen;
        }
        logmsg("ldapd: sasl-mechs count = %lu",
               (unsigned long)ldapd_cfg.nsasl_mechs);
      }
      else if(!strcmp(key, "sasl-step") && n >= 2) {
        pval = val1;
        if(ldapd_cfg.nsasl_steps < LDAPD_MAX_SASL_STEPS &&
           !curlx_str_number(&pval, &num, 127)) {
          struct ldapd_sasl_step *st =
            &ldapd_cfg.sasl_steps[ldapd_cfg.nsasl_steps++];
          st->rc = (int)num;
          if(n >= 3) {
            st->has_creds = TRUE;
            curlx_strcopy(st->creds_b64, sizeof(st->creds_b64),
                          val2, strlen(val2));
          }
          logmsg("ldapd: sasl-step[%lu] rc=%d",
                 (unsigned long)(ldapd_cfg.nsasl_steps - 1), st->rc);
        }
      }
      else if(!strcmp(key, "send-unsolicited") && n >= 2) {
        pval = val1;
        if(!curlx_str_number(&pval, &num, 1000)) {
          ldapd_cfg.send_unsolicited = (long)num;
          logmsg("ldapd: send-unsolicited = %ld", ldapd_cfg.send_unsolicited);
        }
      }
      else if(!strcmp(key, "send-referral") && n >= 2) {
        curlx_strcopy(ldapd_cfg.send_referral, sizeof(ldapd_cfg.send_referral),
                      val1, strlen(val1));
        logmsg("ldapd: send-referral = %s", ldapd_cfg.send_referral);
      }
      else if(!strcmp(key, "bad-attr-name") && n >= 2) {
        curlx_strcopy(ldapd_cfg.bad_attr_b64, sizeof(ldapd_cfg.bad_attr_b64),
                      val1, strlen(val1));
        logmsg("ldapd: bad-attr-name configured");
      }
      else if(!strcmp(key, "send-raw-hex")) {
        const char *hp = buffer + strlen(key);
        while(*hp == ' ' || *hp == '\t')
          hp++;
        curlx_strcopy(ldapd_cfg.send_raw_hex, sizeof(ldapd_cfg.send_raw_hex),
                      hp, strlen(hp));
        logmsg("ldapd: send-raw-hex configured");
      }
    }
  }
  curlx_fclose(fp);
}

/* Write a printable-escaped string to the protocol dump file */
static void ldapd_dump_escaped(FILE *dump,
                               const unsigned char *s,
                               size_t len)
{
  size_t i;
  for(i = 0; i < len; i++) {
    unsigned char c = s[i];
    if(c == '"' || c == '\\')
      fprintf(dump, "\\%c", (int)c);
    else if(c >= 0x20 && c < 0x7f)
      fputc((int)c, dump);
    else
      fprintf(dump, "\\x%02x", (unsigned int)c);
  }
}

/* Request handlers */

static bool ldapd_handle_bind(curl_socket_t fd,
                              FILE *dump,
                              long msgid,
                              struct ldapd_ber *op,
                              struct ldapd_conn_state *cstate)
{
  long version = 0;
  const unsigned char *dn = NULL;
  size_t dn_len = 0;
  unsigned char auth_tag;
  struct ldapd_ber auth_val;
  int rc = ldapd_cfg.bind_result;
  const char *diag = ldapd_cfg.bind_diag;
  unsigned char extra_tag = 0;
  unsigned char *screds = NULL;
  size_t screds_len = 0;
  bool ok;

  if(!ldapd_ber_read_int(op, LDAPD_TAG_INT, &version) ||
     !ldapd_ber_read_bytes(op, LDAPD_TAG_OCTET, &dn, &dn_len) ||
     !ldapd_ber_read_tlv(op, &auth_tag, &auth_val)) {
    logmsg("ldapd: malformed BindRequest");
    return FALSE;
  }

  if(dump) {
    fprintf(dump, "BIND v%ld dn=\"", version);
    ldapd_dump_escaped(dump, dn, dn_len);
    fprintf(dump, "\" ");
  }

  if(auth_tag == LDAPD_AUTH_SIMPLE) {
    if(dump) {
      fprintf(dump, "auth=simple pass=\"");
      ldapd_dump_escaped(dump, auth_val.p, auth_val.left);
      fprintf(dump, "\"\n");
      fflush(dump);
    }
    if(ldapd_cfg.require_bind) {
      if(dn_len != strlen(ldapd_cfg.req_dn) ||
         memcmp(dn, ldapd_cfg.req_dn, dn_len) ||
         auth_val.left != strlen(ldapd_cfg.req_pass) ||
         memcmp(auth_val.p, ldapd_cfg.req_pass, auth_val.left)) {
        rc = LDAPD_RC_INVALID_CREDENTIALS;
        diag = "invalid credentials";
      }
    }
  }
  else if(auth_tag == LDAPD_AUTH_SASL) {
    const unsigned char *mech = NULL;
    size_t mech_len = 0;
    const unsigned char *cred = NULL;
    size_t cred_len = 0;
    if(!ldapd_ber_read_bytes(&auth_val, LDAPD_TAG_OCTET, &mech, &mech_len)) {
      logmsg("ldapd: malformed SASL BindRequest");
      return FALSE;
    }
    if(auth_val.left > 0)
      (void)ldapd_ber_read_bytes(&auth_val, LDAPD_TAG_OCTET,
                                 &cred, &cred_len);
    if(dump) {
      char *b64 = NULL;
      size_t b64len = 0;
      fprintf(dump, "auth=sasl mech=\"");
      ldapd_dump_escaped(dump, mech, mech_len);
      fprintf(dump, "\"");
      if(cred && cred_len > 0 &&
         !curlx_base64_encode(cred, cred_len, &b64, &b64len)) {
        fprintf(dump, " cred=\"%.*s\"", (int)b64len, b64);
        free(b64);
      }
      fprintf(dump, "\n");
      fflush(dump);
    }
    if(cstate->sasl_step_idx < ldapd_cfg.nsasl_steps) {
      const struct ldapd_sasl_step *st =
        &ldapd_cfg.sasl_steps[cstate->sasl_step_idx++];
      rc = st->rc;
      if(st->has_creds) {
        if(!curlx_base64_decode(st->creds_b64, &screds, &screds_len))
          extra_tag = LDAPD_TAG_SASL_CREDS;
      }
    }
  }
  else {
    if(dump) {
      fprintf(dump, "auth=0x%02x\n", (unsigned int)auth_tag);
      fflush(dump);
    }
  }

  if(version == 3 && ldapd_cfg.bind_v3_error >= 0) {
    rc = ldapd_cfg.bind_v3_error;
    diag = "protocol version not supported";
  }

  if(ldapd_cfg.delay_ms > 0)
    curlx_wait_ms(ldapd_cfg.delay_ms);

  ok = ldapd_send_result_extra(fd, msgid, LDAPD_OP_BIND_RESP, rc, "", diag,
                               extra_tag, screds, screds_len);
  free(screds);
  if(!ok)
    return FALSE;

  if(ldapd_cfg.close_after_bind) {
    logmsg("ldapd: closing after bind as requested");
    return FALSE;
  }
  return TRUE;
}

static const char *ldapd_scope_name(long scope)
{
  switch(scope) {
  case 0:
    return "base";
  case 1:
    return "one";
  case 2:
    return "sub";
  default:
    return "unknown";
  }
}

static bool ldapd_handle_search(curl_socket_t fd,
                                FILE *dump,
                                long msgid,
                                struct ldapd_ber *op)
{
  const unsigned char *base = NULL;
  size_t base_len = 0;
  long scope = 0;
  long deref = 0;
  long sizelimit = 0;
  long timelimit = 0;
  bool typesonly = FALSE;
  struct ldapd_buf filter_str;
  unsigned char atag;
  struct ldapd_ber attrs_seq;
  bool ok = FALSE;
  FILE *stream = NULL;
  char *rawdata = NULL;
  size_t rawlen = 0;
  bool wants_sasl_mechs = FALSE;
  struct ldapd_entry *entries = NULL;
  size_t nentries = 0;
  size_t i;

  ldapd_buf_init(&filter_str);

  if(!ldapd_ber_read_bytes(op, LDAPD_TAG_OCTET, &base, &base_len) ||
     !ldapd_ber_read_int(op, LDAPD_TAG_ENUM, &scope) ||
     !ldapd_ber_read_int(op, LDAPD_TAG_ENUM, &deref) ||
     !ldapd_ber_read_int(op, LDAPD_TAG_INT, &sizelimit) ||
     !ldapd_ber_read_int(op, LDAPD_TAG_INT, &timelimit) ||
     !ldapd_ber_read_bool(op, &typesonly) ||
     !ldapd_decode_filter(op, &filter_str, 0) ||
     !ldapd_ber_read_tlv(op, &atag, &attrs_seq) || atag != LDAPD_TAG_SEQ) {
    logmsg("ldapd: malformed SearchRequest");
    goto done;
  }

  (void)deref;
  (void)sizelimit;
  (void)timelimit;
  (void)typesonly;

  {
    bool first_attr = TRUE;
    if(dump) {
      fprintf(dump, "SEARCH base=\"");
      ldapd_dump_escaped(dump, base, base_len);
      fprintf(dump, "\" scope=%s filter=\"", ldapd_scope_name(scope));
      ldapd_dump_escaped(dump, filter_str.data, filter_str.len);
      fprintf(dump, "\" attrs=");
    }
    while(attrs_seq.left > 0) {
      const unsigned char *aname;
      size_t alen;
      if(!ldapd_ber_read_bytes(&attrs_seq, LDAPD_TAG_OCTET, &aname, &alen))
        break;
      if(base_len == 0 && scope == 0 && alen == 23 &&
         !CURL_STRNICMP((const char *)aname, "supportedSASLMechanisms", 23)) {
        wants_sasl_mechs = TRUE;
      }
      if(dump) {
        if(!first_attr)
          fputc(',', dump);
        ldapd_dump_escaped(dump, aname, alen);
      }
      first_attr = FALSE;
    }
    if(dump) {
      if(first_attr)
        fputc('*', dump);
      fputc('\n', dump);
      fflush(dump);
    }
  }

  if(ldapd_cfg.delay_ms > 0)
    curlx_wait_ms(ldapd_cfg.delay_ms);

  if(wants_sasl_mechs && ldapd_cfg.nsasl_mechs > 0) {
    struct ldapd_entry rootdse;
    memset(&rootdse, 0, sizeof(rootdse));
    for(i = 0; i < ldapd_cfg.nsasl_mechs; i++) {
      if(!ldapd_entry_add_attr(&rootdse, "supportedSASLMechanisms", 23,
                               (const unsigned char *)ldapd_cfg.sasl_mechs[i],
                               strlen(ldapd_cfg.sasl_mechs[i]))) {
        ldapd_free_entry_contents(&rootdse);
        goto done;
      }
    }
    ok = ldapd_send_search_entry(fd, msgid, &rootdse) &&
         ldapd_send_result(fd, msgid, LDAPD_OP_SEARCH_DONE,
                           LDAPD_RC_SUCCESS, "", "");
    ldapd_free_entry_contents(&rootdse);
    goto done;
  }

  if(ldapd_cfg.send_raw_hex[0]) {
    (void)ldapd_send_raw_hex(fd, ldapd_cfg.send_raw_hex);
    goto done; /* close connection after raw payload */
  }

  if(ldapd_cfg.testnum > 0) {
    stream = test2fopen(ldapd_cfg.testnum, logdir);
    if(stream) {
      int gperr = getpart(&rawdata, &rawlen, "reply", "data", stream);
      curlx_fclose(stream);
      stream = NULL;
      if(!gperr && rawdata && rawlen > 0) {
        if(!ldapd_parse_entries(rawdata, rawlen, &entries, &nentries)) {
          logmsg("ldapd: failed to parse <reply><data> entries");
          goto done;
        }
      }
      free(rawdata);
      rawdata = NULL;
    }
    else {
      logmsg("ldapd: could not open test file %ld", ldapd_cfg.testnum);
    }
  }

  if(ldapd_cfg.bad_attr_b64[0]) {
    unsigned char *badname = NULL;
    size_t badlen = 0;
    if(!curlx_base64_decode(ldapd_cfg.bad_attr_b64, &badname, &badlen)) {
      struct ldapd_entry *ne = realloc(entries,
                                       (nentries + 1) * sizeof(*ne));
      if(ne) {
        static const char bad_dn[] = "cn=bad,dc=example,dc=com";
        static const unsigned char bad_val[] = "val";
        struct ldapd_entry *be;
        entries = ne;
        be = &entries[nentries];
        memset(be, 0, sizeof(*be));
        be->dn = malloc(sizeof(bad_dn) - 1);
        if(be->dn) {
          memcpy(be->dn, bad_dn, sizeof(bad_dn) - 1);
          be->dn_len = sizeof(bad_dn) - 1;
          nentries++;
          (void)ldapd_entry_add_attr(be, (const char *)badname, badlen,
                                     bad_val, sizeof(bad_val) - 1);
        }
      }
      free(badname);
    }
  }

  if(ldapd_cfg.send_unsolicited > 0) {
    long u;
    for(u = 0; u < ldapd_cfg.send_unsolicited; u++) {
      if(!ldapd_send_unsolicited(fd))
        goto done;
    }
  }

  for(i = 0; i < nentries; i++) {
    if(!ldapd_send_search_entry(fd, msgid, &entries[i]))
      goto done;
    if(ldapd_cfg.close_mid_search) {
      logmsg("ldapd: closing mid-search as requested");
      goto done;
    }
  }

  if(ldapd_cfg.send_referral[0]) {
    if(!ldapd_send_referral(fd, msgid, ldapd_cfg.send_referral))
      goto done;
  }

  if(ldapd_cfg.no_search_done) {
    ok = TRUE;
    goto done;
  }

  ok = ldapd_send_result(fd, msgid, LDAPD_OP_SEARCH_DONE,
                         ldapd_cfg.search_result, "",
                         ldapd_cfg.search_diag);

done:
  if(stream)
    curlx_fclose(stream);
  free(rawdata);
  ldapd_free_entries(entries, nentries);
  ldapd_buf_free(&filter_str);
  return ok;
}

static bool ldapd_handle_extended(curl_socket_t fd,
                                  FILE *dump,
                                  long msgid,
                                  struct ldapd_ber *op)
{
  const unsigned char *oid = NULL;
  size_t oid_len = 0;

  if(!ldapd_ber_read_bytes(op, 0x80, &oid, &oid_len)) {
    logmsg("ldapd: malformed ExtendedRequest");
    return FALSE;
  }

  if(dump) {
    fprintf(dump, "EXTENDED oid=\"");
    ldapd_dump_escaped(dump, oid, oid_len);
    fprintf(dump, "\"\n");
    fflush(dump);
  }

  if(oid_len == 22 && !memcmp(oid, "1.3.6.1.4.1.1466.20037", 22)) {
    return ldapd_send_result(fd, msgid, LDAPD_OP_EXT_RESP,
                             ldapd_cfg.starttls_result, "",
                             ldapd_cfg.starttls_diag);
  }

  return ldapd_send_result(fd, msgid, LDAPD_OP_EXT_RESP,
                           LDAPD_RC_UNWILLING, "",
                           "unsupported extended operation");
}

#define LDAPD_MAX_CLIENTS 16

struct ldapd_client {
  curl_socket_t fd;
  struct ldapd_buf inbuf;
  struct ldapd_conn_state cstate;
};

static bool ldapd_dispatch_pdu(struct ldapd_client *c,
                               FILE *dump,
                               const unsigned char *pdu,
                               size_t pdulen)
{
  struct ldapd_ber outer;
  struct ldapd_ber msg;
  struct ldapd_ber op;
  unsigned char tag = 0;
  unsigned char op_tag;
  long msgid = 0;

  logmsg("READ %lu bytes", (unsigned long)pdulen);
  loghex(pdu, (ssize_t)pdulen);

  outer.p = pdu;
  outer.left = pdulen;
  if(!ldapd_ber_read_tlv(&outer, &tag, &msg) || tag != LDAPD_TAG_SEQ) {
    logmsg("ldapd: expected LDAPMessage SEQUENCE, got 0x%02x", tag);
    return FALSE;
  }
  if(!ldapd_ber_read_int(&msg, LDAPD_TAG_INT, &msgid) ||
     !ldapd_ber_read_tlv(&msg, &op_tag, &op)) {
    logmsg("ldapd: malformed LDAPMessage header");
    return FALSE;
  }

  logmsg("ldapd: received op 0x%02x msgid %ld", op_tag, msgid);

  if(op_tag == LDAPD_OP_BIND_REQ)
    return ldapd_handle_bind(c->fd, dump, msgid, &op, &c->cstate);
  else if(op_tag == LDAPD_OP_SEARCH_REQ)
    return ldapd_handle_search(c->fd, dump, msgid, &op);
  else if(op_tag == LDAPD_OP_EXT_REQ)
    return ldapd_handle_extended(c->fd, dump, msgid, &op);
  else if(op_tag == LDAPD_OP_ABANDON_REQ) {
    long target = 0;
    if(op.left >= 1 && op.left <= sizeof(long)) {
      size_t i;
      unsigned long acc = (op.p[0] & 0x80) ? ~0UL : 0UL;
      for(i = 0; i < op.left; i++)
        acc = (acc << 8) | op.p[i];
      target = (long)acc;
    }
    if(dump) {
      fprintf(dump, "ABANDON msgid=%ld\n", target);
      fflush(dump);
    }
    return TRUE;
  }
  else if(op_tag == LDAPD_OP_UNBIND_REQ) {
    if(dump) {
      fprintf(dump, "UNBIND\n");
      fflush(dump);
    }
    return FALSE;
  }
  else {
    logmsg("ldapd: unsupported protocolOp 0x%02x", op_tag);
    return FALSE;
  }
}

static void ldapd_close_client(struct ldapd_client *c)
{
  if(c->fd != CURL_SOCKET_BAD) {
    logmsg("====> Client disconnect, fd %ld", (long)c->fd);
    sclose(c->fd);
    c->fd = CURL_SOCKET_BAD;
  }
  ldapd_buf_free(&c->inbuf);
  memset(&c->cstate, 0, sizeof(c->cstate));
}

static void ldapd_run_loop(curl_socket_t listenfd)
{
  struct ldapd_client clients[LDAPD_MAX_CLIENTS];
  size_t i;
  size_t active = 0;
  FILE *dump = NULL;
  char dumpfile[256];

  for(i = 0; i < LDAPD_MAX_CLIENTS; i++) {
    clients[i].fd = CURL_SOCKET_BAD;
    ldapd_buf_init(&clients[i].inbuf);
    memset(&clients[i].cstate, 0, sizeof(clients[i].cstate));
  }

  snprintf(dumpfile, sizeof(dumpfile), "%s/%s", logdir, LDAPD_REQUEST_DUMP);

  while(!got_exit_signal) {
    fd_set fds_read;
    fd_set fds_write;
    fd_set fds_err;
    int maxfd = (int)listenfd;
    ssize_t rc;
    int sockerr = 0;
    char errbuf[STRERROR_LEN];

#ifdef HAVE_GETPPID
    /* As a last resort, quit if ldapd process becomes orphan. */
    if(getppid() <= 1) {
      logmsg("process becomes orphan, exiting");
      break;
    }
#endif

    FD_ZERO(&fds_read);
    FD_ZERO(&fds_write);
    FD_ZERO(&fds_err);
    FD_SET(listenfd, &fds_read);
    for(i = 0; i < LDAPD_MAX_CLIENTS; i++) {
      if(clients[i].fd != CURL_SOCKET_BAD) {
        FD_SET(clients[i].fd, &fds_read);
        if((int)clients[i].fd > maxfd)
          maxfd = (int)clients[i].fd;
      }
    }

    do {
      rc = select(maxfd + 1, &fds_read, &fds_write, &fds_err, NULL);
      if(got_exit_signal) {
        logmsg("signalled to die, exiting...");
        goto loop_done;
      }
    } while((rc == -1) && ((sockerr = SOCKERRNO) == SOCKEINTR));

    if(rc < 0) {
      logmsg("select() failed with error (%d) %s",
             sockerr, curlx_strerror(sockerr, errbuf, sizeof(errbuf)));
      break;
    }

    if(FD_ISSET(listenfd, &fds_read)) {
      curl_socket_t newfd = accept(listenfd, NULL, NULL);
      if(newfd == CURL_SOCKET_BAD) {
        sockerr = SOCKERRNO;
        logmsg("accept() failed with error (%d) %s",
               sockerr, curlx_strerror(sockerr, errbuf, sizeof(errbuf)));
      }
      else {
        size_t slot = LDAPD_MAX_CLIENTS;
        for(i = 0; i < LDAPD_MAX_CLIENTS; i++) {
          if(clients[i].fd == CURL_SOCKET_BAD) {
            slot = i;
            break;
          }
        }
        if(slot == LDAPD_MAX_CLIENTS) {
          logmsg("ldapd: too many clients, rejecting fd %ld", (long)newfd);
          sclose(newfd);
        }
        else {
          if(active == 0) {
            set_advisor_read_lock(loglockfile);
            ldapd_getconfig();
            dump = curlx_fopen(dumpfile, "ab");
            if(!dump)
              logmsg("ldapd: failed to open %s", dumpfile);
          }
          clients[slot].fd = newfd;
          ldapd_buf_init(&clients[slot].inbuf);
          memset(&clients[slot].cstate, 0, sizeof(clients[slot].cstate));
          active++;
          logmsg("====> Client connect, fd %ld (active %lu)",
                 (long)newfd, (unsigned long)active);
        }
      }
    }

    for(i = 0; i < LDAPD_MAX_CLIENTS; i++) {
      struct ldapd_client *c = &clients[i];
      if(c->fd != CURL_SOCKET_BAD && FD_ISSET(c->fd, &fds_read)) {
        unsigned char tmp[4096];
        ssize_t nread = sread(c->fd, tmp, sizeof(tmp));
        bool keep = TRUE;

        if(nread <= 0) {
          if(nread < 0 && SOCKERRNO == SOCKEINTR && !got_exit_signal)
            continue;
          keep = FALSE;
        }
        else if(!ldapd_buf_append(&c->inbuf, tmp, (size_t)nread)) {
          keep = FALSE;
        }
        else {
          for(;;) {
            size_t pdulen = 0;
            int fr = ldapd_try_frame_pdu(c->inbuf.data, c->inbuf.len,
                                         &pdulen);
            if(fr < 0) {
              keep = FALSE;
              break;
            }
            if(fr == 0)
              break;
            if(!ldapd_dispatch_pdu(c, dump, c->inbuf.data, pdulen)) {
              keep = FALSE;
              break;
            }
            if(pdulen < c->inbuf.len) {
              memmove(c->inbuf.data, c->inbuf.data + pdulen,
                      c->inbuf.len - pdulen);
            }
            c->inbuf.len -= pdulen;
          }
        }

        if(!keep) {
          ldapd_close_client(c);
          active--;
          if(active == 0) {
            if(dump) {
              curlx_fclose(dump);
              dump = NULL;
            }
            clear_advisor_read_lock(loglockfile);
          }
        }
      }
    }
  }

loop_done:
  for(i = 0; i < LDAPD_MAX_CLIENTS; i++)
    ldapd_close_client(&clients[i]);
  if(dump)
    curlx_fclose(dump);
  if(active > 0)
    clear_advisor_read_lock(loglockfile);
}

static int test_ldapd(int argc, const char *argv[])
{
  curl_socket_t sock = CURL_SOCKET_BAD;
  int wrotepidfile = 0;
  int wroteportfile = 0;
  int sockerr;
  char errbuf[STRERROR_LEN];
  int arg = 1;

  pidname = ".ldapd.pid";
  portname = ".ldapd.port";
  serverlogfile = "log/ldapd.log";
  configfile = "ldapd.config";
  server_port = 389; /* LDAP default port */

  while(argc > arg) {
    const char *opt;
    curl_off_t num;
    if(!strcmp("--version", argv[arg])) {
      printf("ldapd IPv4%s\n",
#ifdef USE_IPV6
             "/IPv6"
#else
             ""
#endif
      );
      return 0;
    }
    else if(!strcmp("--pidfile", argv[arg])) {
      arg++;
      if(argc > arg)
        pidname = argv[arg++];
    }
    else if(!strcmp("--portfile", argv[arg])) {
      arg++;
      if(argc > arg)
        portname = argv[arg++];
    }
    else if(!strcmp("--config", argv[arg])) {
      arg++;
      if(argc > arg)
        configfile = argv[arg++];
    }
    else if(!strcmp("--logfile", argv[arg])) {
      arg++;
      if(argc > arg)
        serverlogfile = argv[arg++];
    }
    else if(!strcmp("--logdir", argv[arg])) {
      arg++;
      if(argc > arg)
        logdir = argv[arg++];
    }
    else if(!strcmp("--ipv6", argv[arg])) {
#ifdef USE_IPV6
      socket_type = "IPv6";
      socket_domain = AF_INET6;
#endif
      arg++;
    }
    else if(!strcmp("--ipv4", argv[arg])) {
      socket_type = "IPv4";
      socket_domain = AF_INET;
      arg++;
    }
    else if(!strcmp("--port", argv[arg])) {
      arg++;
      if(argc > arg) {
        opt = argv[arg];
        if(curlx_str_number(&opt, &num, 0xffff)) {
          fprintf(stderr, "ldapd: invalid --port argument (%s)\n", argv[arg]);
          return 0;
        }
        server_port = (uint16_t)num;
        arg++;
      }
    }
    else {
      puts("Usage: ldapd [option]\n"
           " --config [file]\n"
           " --version\n"
           " --logfile [file]\n"
           " --logdir [directory]\n"
           " --pidfile [file]\n"
           " --portfile [file]\n"
           " --ipv4\n"
           " --ipv6\n"
           " --port [port]\n");
      return 0;
    }
  }

  snprintf(loglockfile, sizeof(loglockfile), "%s/%s/ldap-%s.lock",
           logdir, SERVERLOGS_LOCKDIR, socket_type);

  CURL_BINMODE(stdin);
  CURL_BINMODE(stdout);
  CURL_BINMODE(stderr);

  install_signal_handlers(FALSE);

  sock = socket(socket_domain, SOCK_STREAM, 0);
  if(sock == CURL_SOCKET_BAD) {
    sockerr = SOCKERRNO;
    logmsg("Error creating socket (%d) %s",
           sockerr, curlx_strerror(sockerr, errbuf, sizeof(errbuf)));
    goto ldapd_cleanup;
  }

  sock = sockdaemon(sock, &server_port, NULL, FALSE);
  if(sock == CURL_SOCKET_BAD)
    goto ldapd_cleanup;

  logmsg("Running %s version", socket_type);
  logmsg("Listening on port %hu", server_port);

  wrotepidfile = write_pidfile(pidname);
  if(!wrotepidfile)
    goto ldapd_cleanup;

  wroteportfile = write_portfile(portname, server_port);
  if(!wroteportfile)
    goto ldapd_cleanup;

  ldapd_run_loop(sock);

ldapd_cleanup:

  if(sock != CURL_SOCKET_BAD)
    sclose(sock);

  if(wrotepidfile)
    unlink(pidname);
  if(wroteportfile)
    unlink(portname);

  restore_signal_handlers(FALSE);

  if(got_exit_signal) {
    logmsg("============> ldapd exits with signal (%d)", exit_signal);
    return 0;
  }

  logmsg("============> ldapd quits");
  return 0;
}
