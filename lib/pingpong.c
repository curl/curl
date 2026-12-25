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
 *   'pingpong' is for generic back-and-forth support functions used by FTP,
 *   IMAP, POP3, SMTP and whatever more that likes them.
 *
 ***************************************************************************/
#include "curl_setup.h"

#include "urldata.h"
#include "pingpong.h"

#ifdef USE_PINGPONG

#include "cfilters.h"
#include "connect.h"
#include "multiif.h"
#include "sendf.h"
#include "curl_trc.h"
#include "select.h"
#include "progress.h"

/* call this to log "activity" from the server, which makes the server
   response timeout count from now */
void Curl_pp_activity(struct Curl_easy *data, struct pingpong *pp)
{
  pp->response = *Curl_pgrs_now(data);
}

timediff_t Curl_pp_state_timeleft_ms(struct Curl_easy *data,
                                     struct pingpong *pp)
{
  const struct curltime *pnow = Curl_pgrs_now(data);
  timediff_t xfer_remain_ms;
  timediff_t remain_ms = data->set.server_response_timeout ?
    data->set.server_response_timeout : PINGPONG_TIMEOUT_MS;

  /* If the overall transfer has less time remaining than pingpong
   * has otherwise for the state, return that. */
  remain_ms -= curlx_ptimediff_ms(pnow, &pp->response);
  /* transfer remaining time is 0, when it has no timeout. */
  xfer_remain_ms = Curl_timeleft_now_ms(data, pnow);
  if(xfer_remain_ms)
    return CURLMIN(remain_ms, xfer_remain_ms);
  return remain_ms;
}

static CURLcode pp_recv(struct pingpong *pp,
                        struct Curl_easy *data,
                        char *buf, size_t blen,
                        size_t *pnread)
{
  CURLcode result =
    pp->do_recv ?
    pp->do_recv(data, pp->io_user_data, buf, blen, pnread) :
    Curl_conn_recv(data, buf, blen, pnread);

  if(!result)
    Curl_pp_activity(data, pp);

  return result;
}

static CURLcode pp_send(struct pingpong *pp,
                        struct Curl_easy *data,
                        char *buf, size_t blen,
                        bool eos,
                        size_t *pnwritten)
{
  CURLcode result =
    pp->do_send ?
    pp->do_send(data, pp->io_user_data, buf, blen, eos, pnwritten) :
    Curl_conn_send(data, buf, blen, eos, pnwritten);

  if(!result)
    Curl_pp_activity(data, pp);

  return result;
}

static CURLcode pp_poll(struct pingpong *pp,
                        struct Curl_easy *data,
                        bool want_send, bool want_recv,
                        timediff_t timeout_ms)
{
  if(pp->do_poll)
    return pp->do_poll(data, pp->io_user_data, want_send, want_recv,
                       timeout_ms);
  else {
    if(Curl_conn_data_pending(data))
      return CURLE_OK;
    else {
      curl_socket_t sock = data->conn->chain.sock;
      int rc = Curl_socket_check(want_recv ? sock : CURL_SOCKET_BAD,
                                 want_send ? sock : CURL_SOCKET_BAD,
                                 timeout_ms);
      if(rc == -1) {
        failf(data, "select/poll error");
        return want_send ? CURLE_SEND_ERROR : CURLE_RECV_ERROR;
      }
      return rc ? CURLE_OK : CURLE_AGAIN;
    }
  }
}

/*
 * Curl_pp_statemach()
 */
CURLcode Curl_pp_statemach(struct Curl_easy *data,
                           struct pingpong *pp, bool block)
{
  timediff_t timeout_ms = Curl_pp_state_timeleft_ms(data, pp);
  CURLcode result = CURLE_OK;

  if(timeout_ms <= 0) {
    failf(data, "server response timeout");
    return CURLE_OPERATION_TIMEDOUT; /* already too little time */
  }

  if(!pp->overflow) {
    /* Wake the multi socket API even when the server sends no response. */
    Curl_expire(data, timeout_ms, EXPIRE_SERVER_RESPONSE);
    if(block) {
      timediff_t interval_ms = 1000; /* use 1 second timeout intervals */
      if(timeout_ms < interval_ms)
        interval_ms = timeout_ms;

      result = pp_poll(pp, data, pp->sendleft, !pp->sendleft, interval_ms);
      if(result == CURLE_AGAIN) {
        if(interval_ms && (Curl_pp_state_timeleft_ms(data, pp) <= 0))
          return CURLE_OPERATION_TIMEDOUT;
        return Curl_pgrsCheck(data);
      }
      else if(!result)
        result = Curl_pgrsCheck(data);
    }
  }

  return result ? result : pp->statemachine(data, data->conn);
}

/* initialize stuff to prepare for reading a fresh new response */
void Curl_pp_init(struct pingpong *pp, const struct curltime *pnow)
{
  DEBUGASSERT(!pp->initialized);
  pp->nread_resp = 0;
  pp->response = *pnow; /* start response time-out */
  pp->pending_resp = TRUE;
  curlx_dyn_init(&pp->sendbuf, DYN_PINGPPONG_CMD);
  curlx_dyn_init(&pp->recvbuf, DYN_PINGPPONG_CMD);
  pp->initialized = TRUE;
}

void Curl_pp_set_io(struct pingpong *pp,
                    Curl_pp_send_cb *do_send,
                    Curl_pp_recv_cb *do_recv,
                    Curl_pp_poll_cb *do_poll,
                    void *io_user_data)
{
  DEBUGASSERT(pp->initialized);
  pp->do_send = do_send;
  pp->do_recv = do_recv;
  pp->do_poll = do_poll;
  pp->io_user_data = io_user_data;
}

CURLcode Curl_pp_vsendf(struct Curl_easy *data,
                        struct pingpong *pp,
                        const char *prefix,
                        const char *fmt,
                        va_list args)
{
  size_t bytes_written = 0;
  size_t write_len;
  char *s;
  CURLcode result = CURLE_OK;
  struct connectdata *conn = data->conn;

  DEBUGASSERT(pp->sendleft == 0);
  DEBUGASSERT(pp->sendsize == 0);
  DEBUGASSERT(!pp->sendthis);

  if(!conn)
    /* cannot send without a connection! */
    return CURLE_SEND_ERROR;

  curlx_dyn_reset(&pp->sendbuf);
  pp->sendthis = NULL;
  pp->sendleft = pp->sendsize = 0;
  if(prefix) {
    result = curlx_dyn_add(&pp->sendbuf, prefix);
    if(!result)
      result = curlx_dyn_addn(&pp->sendbuf, " ", 1);
  }
  if(!result)
    result = curlx_dyn_vaddf(&pp->sendbuf, fmt, args);
  if(result)
    return result;

  /* append CRLF */
  result = curlx_dyn_addn(&pp->sendbuf, "\r\n", 2);
  if(result)
    return result;

  pp->pending_resp = TRUE;
  write_len = curlx_dyn_len(&pp->sendbuf);
  s = curlx_dyn_ptr(&pp->sendbuf);

  result = pp_send(pp, data, s, write_len, FALSE, &bytes_written);
  if(result == CURLE_AGAIN) {
    bytes_written = 0;
  }
  else if(result)
    return result;

  Curl_debug(data, CURLINFO_HEADER_OUT, s, bytes_written);

  if(bytes_written < write_len) {
    /* the whole chunk was not sent, keep it around and adjust sizes */
    pp->sendthis = s;
    pp->sendsize = write_len;
    pp->sendleft = write_len - bytes_written;
  }
  else {
    pp->sendthis = NULL;
    pp->sendleft = pp->sendsize = 0;
    pp->response = *Curl_pgrs_now(data);
  }

  return CURLE_OK;
}

CURLcode Curl_pp_sendf(struct Curl_easy *data, struct pingpong *pp,
                       const char *fmt, ...)
{
  CURLcode result;
  va_list ap;
  va_start(ap, fmt);

  result = Curl_pp_vsendf(data, pp, NULL, fmt, ap);

  va_end(ap);

  return result;
}

/*
 * Curl_pp_readresp()
 *
 * Reads a piece of a server response.
 */
CURLcode Curl_pp_readresp(struct Curl_easy *data,
                          struct pingpong *pp,
                          int *code, /* return the server code if done */
                          size_t *size) /* size of the response */
{
  struct connectdata *conn = data->conn;
  CURLcode result = CURLE_OK;
  size_t gotbytes;
  char buffer[900];
  size_t toread = sizeof(buffer);
  int maxloops = 10;

  *code = 0; /* 0 for errors or not done */
  *size = 0;

  do {
    gotbytes = 0;
    if(pp->nfinal) {
      /* a previous call left this many bytes in the beginning of the buffer as
         that was the final line; now ditch that */
      size_t full = curlx_dyn_len(&pp->recvbuf);

      /* trim off the "final" leading part */
      curlx_dyn_tail(&pp->recvbuf, full - pp->nfinal);

      pp->nfinal = 0; /* now gone */
    }
    if(!pp->overflow) {
      if(!maxloops--) /* do not get stuck */
        return CURLE_OK;

      /* do not read more than what still fits in recvbuf (dynbuf keeps one
         byte for the null terminator) */
      toread = DYN_PINGPPONG_CMD - 1 - curlx_dyn_len(&pp->recvbuf);
      if(!toread || (toread > sizeof(buffer)))
        toread = sizeof(buffer);

      result = pp_recv(pp, data, buffer, toread, &gotbytes);
      if(result == CURLE_AGAIN)
        return CURLE_OK;

      if(result)
        return result;

      if(!gotbytes) {
        failf(data, "response reading failed (errno: %d)", SOCKERRNO);
        return CURLE_RECV_ERROR;
      }

      result = curlx_dyn_addn(&pp->recvbuf, buffer, gotbytes);
      if(result)
        return result;

      data->req.resp_all_hds_len += (unsigned int)gotbytes;

      pp->nread_resp += gotbytes;
    }

    do {
      const char *line = curlx_dyn_ptr(&pp->recvbuf);
      size_t buflen = curlx_dyn_len(&pp->recvbuf);
      const char *nl = memchr(line, '\n', buflen);

      /* When an incomplete response line is buffered and the protocol opts
         in for it (an IMAP SEARCH reply, which lists every matching message
         on one line and can be arbitrarily long), stream its content to the
         download body as it arrives instead of waiting for the whole line.
         The line is still kept in the receive buffer for the header callback
         for as long as it fits there, so a line that fits is passed on whole
         once complete, exactly as any other line, while a longer one, which
         used to fail the transfer with CURLE_TOO_LARGE, is delivered to the
         body only. Once started (pp->streaming) the line is streamed until
         its terminating newline arrives. */
      if(pp->streaming ||
         (!nl && pp->stream_resp &&
          pp->stream_resp(data, conn, line, buflen))) {
        size_t end = nl ? (size_t)(nl - line + 1) : buflen;
        if(end > pp->streamed) {
          /* the part of the line not yet written to the body */
          const char *chunk = line + pp->streamed;
          size_t chunklen = end - pp->streamed;
          if(memchr(chunk, 0, chunklen)) {
            failf(data, "NUL byte in server response line");
            return CURLE_WEIRD_SERVER_REPLY;
          }
          result = Curl_client_write(data, CLIENTWRITE_BODY, chunk, chunklen);
          if(result)
            return result;
          pp->streamed = end;
        }
        if(nl) {
          /* the streamed line is complete */
          if(!pp->stream_dropped) {
            /* it fitted the buffer: pass it on whole, like any other line */
            Curl_debug(data, CURLINFO_HEADER_IN, line, end);
            result = Curl_client_write(data, CLIENTWRITE_INFO, line, end);
            if(result)
              return result;
          }
          pp->streaming = FALSE;
          pp->stream_dropped = FALSE;
          pp->streamed = 0;
          if(buflen > end)
            /* keep whatever follows (e.g. the tagged response line) */
            curlx_dyn_tail(&pp->recvbuf, buflen - end);
          else
            curlx_dyn_reset(&pp->recvbuf);
          continue; /* re-scan any remaining buffered data */
        }
        /* still no newline: wait for more */
        pp->streaming = TRUE;
        pp->overflow = 0;
        if(!pp->stream_dropped &&
           (buflen >= DYN_PINGPPONG_CMD - 1)) {
          /* the buffer is full: the line is too long to be passed on to the
             header callback, keep streaming it to the body only */
          infof(data, "Response line too long for the header callback, "
                "delivered to the body only");
          pp->stream_dropped = TRUE;
        }
        if(pp->stream_dropped) {
          /* all buffered data is already in the body, drop it */
          pp->streamed = 0;
          curlx_dyn_reset(&pp->recvbuf);
        }
        break;
      }

      if(nl) {
        /* a newline is CRLF in pp-talk, so the CR is ignored as
           the line is not really terminated until the LF comes */
        size_t length = nl - line + 1;

        if(memchr(line, 0, length)) {
          /* The response line is passed on as a "header" below, so reject an
             embedded NUL byte the same way verify_header() does for HTTP. */
          failf(data, "NUL byte in server response line");
          return CURLE_WEIRD_SERVER_REPLY;
        }

        /* output debug output if that is requested */
        Curl_debug(data, CURLINFO_HEADER_IN, line, length);

        /*
         * Pass all response-lines to the callback function registered for
         * "headers". The response lines can be seen as a kind of headers.
         */
        result = Curl_client_write(data, CLIENTWRITE_INFO, line, length);
        if(result)
          return result;

        if(pp->endofresp(data, conn, line, length, code)) {
          /* When at "end of response", keep the endofresp line first in the
             buffer since it will be accessed outside (by pingpong
             parsers). Store the overflow counter to inform about additional
             data in this buffer after the endofresp line. */
          pp->nfinal = length;
          if(curlx_dyn_len(&pp->recvbuf) > length)
            pp->overflow = curlx_dyn_len(&pp->recvbuf) - length;
          else
            pp->overflow = 0;
          *size = pp->nread_resp; /* size of the response */
          pp->nread_resp = 0; /* restart */
          gotbytes = 0; /* force break out of outer loop */
          break;
        }
        if(curlx_dyn_len(&pp->recvbuf) > length)
          /* keep the remaining piece */
          curlx_dyn_tail((&pp->recvbuf), curlx_dyn_len(&pp->recvbuf) - length);
        else
          curlx_dyn_reset(&pp->recvbuf);
      }
      else {
        /* without a newline, there is no overflow */
        pp->overflow = 0;
        break;
      }

    } while(1); /* while there is buffer left to scan */

  } while(gotbytes == toread);

  pp->pending_resp = FALSE;

  return result;
}

CURLcode Curl_pp_pollset(struct Curl_easy *data,
                         struct pingpong *pp,
                         struct easy_pollset *ps)
{
  int flags = pp->sendleft ? CURL_POLL_OUT : CURL_POLL_IN;
  return Curl_pollset_change(data, ps, data->conn->chain.sock,
                             flags, 0);
}

bool Curl_pp_needs_flush(struct Curl_easy *data,
                         struct pingpong *pp)
{
  (void)data;
  return pp->sendleft > 0;
}

CURLcode Curl_pp_flushsend(struct Curl_easy *data,
                           struct pingpong *pp)
{
  /* we have a piece of a command still left to send */
  size_t written;
  CURLcode result;

  if(!Curl_pp_needs_flush(data, pp))
    return CURLE_OK;

  result = pp_send(pp, data,
                   pp->sendthis + pp->sendsize - pp->sendleft,
                   pp->sendleft, FALSE, &written);
  if(result == CURLE_AGAIN) {
    result = CURLE_OK;
    written = 0;
  }
  if(result)
    return result;

  if(written < pp->sendleft) {
    /* only a fraction was sent */
    pp->sendleft -= written;
  }
  else {
    pp->sendthis = NULL;
    pp->sendleft = pp->sendsize = 0;
    pp->response = *Curl_pgrs_now(data);
  }
  return CURLE_OK;
}

CURLcode Curl_pp_disconnect(struct pingpong *pp)
{
  if(pp->initialized) {
    curlx_dyn_free(&pp->sendbuf);
    curlx_dyn_free(&pp->recvbuf);
    memset(pp, 0, sizeof(*pp));
  }
  return CURLE_OK;
}

bool Curl_pp_moredata(struct pingpong *pp)
{
  return !pp->sendleft && curlx_dyn_len(&pp->recvbuf) > pp->nfinal;
}

#endif
