/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Certificate Fetch.
 *
 * Ghoti.io Certificate Fetch is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Certificate Fetch is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * One HTTP/1.1 exchange (exchange.h), over the `http` library's parser and
 * writer.
 */

#include <ghoti.io/certificate-fetch/macros.h>

#include "exchange.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/buffer.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/parser.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <ghoti.io/http/writer.h>

#include <string.h>

struct GCFETCH_Exchange {
  const GCFETCH_Allocator * allocator;
  GHTTP_Parser * parser;
  GHTTP_Buffer * out;
  int interim;   // the head being read is an interim one
  int receiving; // the final head was reported; the content is due
  int over;      // the response ended, or the exchange was cut
};

// The request's octets: its head, with the framing this writes, and its
// content.
static GHTTP_Result write_request(
    GCFETCH_Exchange * x, const GCFETCH_Request * request) {
  GHTTP_Request * rq = NULL;
  GHTTP_Result r = ghttp_request_create(x->allocator, &rq);
  if (r != GHTTP_OK) {
    return r;
  }
  r = ghttp_request_set_method(rq, request->method);
  if (r == GHTTP_OK) {
    r = ghttp_request_set_target(rq, request->target);
  }
  GHTTP_Headers * hs = ghttp_request_headers(rq);
  if (r == GHTTP_OK) {
    r = ghttp_headers_add(hs, "Host", request->authority);
  }
  for (size_t i = 0; r == GHTTP_OK && i < request->field_count; i++) {
    r = ghttp_headers_add(
        hs, request->fields[i].name, request->fields[i].value);
  }
  if (r == GHTTP_OK && request->body != NULL) {
    char digits[24];
    char * p = digits + sizeof digits - 1;
    *p = '\0';
    size_t v = request->body_len;
    do {
      *--p = (char)('0' + v % 10);
      v /= 10;
    } while (v != 0);
    r = ghttp_headers_add(hs, "Content-Length", p);
  }
  if (r == GHTTP_OK) {
    r = ghttp_write_request_head(x->out, rq);
  }
  if (r == GHTTP_OK && request->body != NULL) {
    r = ghttp_buffer_append(x->out, request->body, request->body_len);
  }
  ghttp_request_destroy(rq);
  return r;
}

GCFETCH_Result gcfetch_exchange_create(const GCFETCH_Request * request,
    size_t max_head_bytes, size_t max_body_bytes,
    const GCFETCH_Allocator * allocator, GCFETCH_Exchange ** out) {
  GCFETCH_Exchange * x = gcu_allocator_calloc(allocator, 1, sizeof *x);
  if (x == NULL) {
    return GCFETCH_ERR_OOM;
  }
  x->allocator = allocator;
  GHTTP_Limits cl;
  ghttp_limits_default(&cl);
  cl.max_head_bytes = max_head_bytes;
  if (cl.max_line_length > cl.max_head_bytes) {
    cl.max_line_length = cl.max_head_bytes;
  }
  cl.max_body_bytes = max_body_bytes;
  cl.max_chunk_size = max_body_bytes;
  GHTTP_Result r = ghttp_parser_create(
      GHTTP_PARSE_RESPONSE, &cl, allocator, &x->parser);
  if (r == GHTTP_OK) {
    r = ghttp_buffer_create(allocator, &x->out);
  }
  if (r == GHTTP_OK) {
    r = write_request(x, request);
  }
  if (r == GHTTP_OK) {
    // Which responses have no content depends on the method they answer.
    r = ghttp_parser_expect_response_to(x->parser, request->method);
  }
  if (r != GHTTP_OK) {
    gcfetch_exchange_destroy(x);
    return r == GHTTP_ERR_OOM ? GCFETCH_ERR_OOM : GCFETCH_ERR_INVALID;
  }
  *out = x;
  return GCFETCH_OK;
}

void gcfetch_exchange_destroy(GCFETCH_Exchange * x) {
  if (x == NULL) {
    return;
  }
  ghttp_parser_destroy(x->parser);
  ghttp_buffer_destroy(x->out);
  gcu_allocator_free(x->allocator, x);
}

const uint8_t * gcfetch_exchange_output(
    const GCFETCH_Exchange * x, size_t * out_len) {
  *out_len = ghttp_buffer_size(x->out);
  return (const uint8_t *)ghttp_buffer_data(x->out);
}

static void end(GCFETCH_Exchange * x, GCFETCH_ExchangeEvent * ev) {
  ev->type = GCFETCH_EXCHANGE_END;
  x->over = 1;
}

static void cut(GCFETCH_Exchange * x, GCFETCH_ExchangeEvent * ev) {
  ev->type = GCFETCH_EXCHANGE_CUT;
  x->over = 1;
}

static void report_head(GCFETCH_Exchange * x, GCFETCH_ExchangeEvent * ev) {
  const GHTTP_Response * r = ghttp_parser_response(x->parser);
  const GHTTP_Headers * hs = ghttp_response_headers_const(r);
  ev->type = GCFETCH_EXCHANGE_HEAD;
  ev->status = (unsigned)ghttp_response_status(r);
  ev->headers = hs;
  if (ghttp_parser_framing(x->parser) != GHTTP_FRAMING_LENGTH) {
    return;
  }
  const size_t at = ghttp_headers_find(hs, "Content-Length", 0);
  GHTTP_Field f;
  if (at == GHTTP_HEADERS_NPOS || ghttp_headers_at(hs, at, &f) != GHTTP_OK ||
      f.value_len == 0 || f.value_len > 19) {
    return;
  }
  uint64_t v = 0;
  for (size_t i = 0; i < f.value_len; i++) {
    if (f.value[i] < '0' || f.value[i] > '9') {
      return;
    }
    v = v * 10 + (uint64_t)(f.value[i] - '0');
  }
  ev->declares_length = 1;
  ev->content_length = v;
}

GCFETCH_Result gcfetch_exchange_feed(GCFETCH_Exchange * x,
    const uint8_t * data, size_t len, size_t * out_consumed,
    GCFETCH_ExchangeEvent * ev) {
  memset(ev, 0, sizeof *ev);
  size_t used = 0;
  while (!x->over) {
    size_t k = 0;
    GHTTP_Event pe = GHTTP_EVENT_NEED_MORE;
    GHTTP_Result r =
        ghttp_parser_feed(x->parser, data + used, len - used, &k, &pe);
    if (r != GHTTP_OK) {
      // A response the codec refuses, or one past a bound.
      cut(x, ev);
      *out_consumed = len;
      return r == GHTTP_ERR_OOM ? GCFETCH_ERR_OOM : GCFETCH_OK;
    }
    used += k;
    switch (pe) {
    case GHTTP_EVENT_NEED_MORE:
      *out_consumed = used;
      return GCFETCH_OK;
    case GHTTP_EVENT_HEAD:
      if (ghttp_parser_upgrade(x->parser) != GHTTP_UPGRADE_NONE) {
        // 101 and the rest: a protocol this does not speak.
        cut(x, ev);
        break;
      }
      report_head(x, ev);
      x->interim = ev->status >= 100 && ev->status < 200;
      x->receiving = !x->interim;
      *out_consumed = used;
      return GCFETCH_OK;
    case GHTTP_EVENT_BODY: {
      const void * d = NULL;
      size_t dl = 0;
      ghttp_parser_body(x->parser, &d, &dl);
      if (x->interim) {
        continue; // an interim response has no content
      }
      ev->type = GCFETCH_EXCHANGE_BODY;
      ev->data = d;
      ev->len = dl;
      *out_consumed = used;
      return GCFETCH_OK;
    }
    case GHTTP_EVENT_END:
      if (x->interim) {
        x->interim = 0;
        continue;
      }
      end(x, ev);
      break;
    }
  }
  // Whatever follows, on a connection that was asked to close, is not read.
  *out_consumed = len;
  return GCFETCH_OK;
}

void gcfetch_exchange_finish(
    GCFETCH_Exchange * x, GCFETCH_ExchangeEvent * ev) {
  memset(ev, 0, sizeof *ev);
  if (x->over) {
    return;
  }
  GHTTP_Event pe = GHTTP_EVENT_NEED_MORE;
  GHTTP_Result r = ghttp_parser_finish(x->parser, &pe);
  if (r == GHTTP_OK && pe == GHTTP_EVENT_END && x->receiving) {
    // A response whose content ends with the connection.
    end(x, ev);
    return;
  }
  // Closed before a whole response: never a complete one.
  cut(x, ev);
}
