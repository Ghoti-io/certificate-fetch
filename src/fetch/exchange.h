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
 * One HTTP/1.1 exchange with a responder (RFC 9112): the octets of a request,
 * and what the octets that come back say.
 *
 * It does no I/O: the caller sends the output and feeds what arrives. An
 * exchange is made with its request, so a connection carries one and there is
 * no way to ask a second: nothing one responder sends can be read as the
 * answer to another request. It follows no redirect (a response is only
 * reported), and holds no time of its own.
 *
 * What it reads is bounded before it is parsed. A response that breaks the
 * codec's rules or a bound, an upgrade, or a connection that ends before the
 * response is whole is reported as ::GCFETCH_EXCHANGE_CUT, never as a short
 * response that looks complete.
 */

#ifndef GHOTI_IO_GCFETCH_SRC_FETCH_EXCHANGE_H
#define GHOTI_IO_GCFETCH_SRC_FETCH_EXCHANGE_H

#include <ghoti.io/certificate-fetch/macros.h>

#include "fetch_internal.h"

#include <ghoti.io/certificate-fetch/allocator.h>
#include <ghoti.io/certificate-fetch/core.h>
#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief What a call that reads found. */
typedef enum GCFETCH_ExchangeEventType {
  GCFETCH_EXCHANGE_NONE = 0, ///< Nothing yet; more octets are needed.
  GCFETCH_EXCHANGE_HEAD,     ///< A response head, an interim (1xx) one included.
  GCFETCH_EXCHANGE_BODY,     ///< Content.
  GCFETCH_EXCHANGE_END,      ///< The response is whole. Nothing follows.
  GCFETCH_EXCHANGE_CUT       ///< It never will be. Nothing follows.
} GCFETCH_ExchangeEventType;

/** @brief One event. What it points at is valid until the next call. */
typedef struct GCFETCH_ExchangeEvent {
  GCFETCH_ExchangeEventType type;
  unsigned status;               ///< HEAD: the status code.
  const GHTTP_Headers * headers; ///< HEAD: the fields.
  int declares_length;           ///< HEAD: the content's length was given.
  uint64_t content_length;       ///< HEAD: ... and is this.
  const uint8_t * data;          ///< BODY: the content, any framing removed.
  size_t len;
} GCFETCH_ExchangeEvent;

/** @brief One exchange. */
typedef struct GCFETCH_Exchange GCFETCH_Exchange;

/**
 * @brief Make an exchange, with its request written.
 *
 * @param request The request; not kept.
 * @param max_head_bytes The longest response head read.
 * @param max_body_bytes The most content read.
 * @param allocator Holds everything that is received.
 * @param[out] out The exchange, on success only.
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_OOM; ::GCFETCH_ERR_INVALID when the
 *         request cannot be written.
 */
GCFETCH_Result gcfetch_exchange_create(const GCFETCH_Request * request,
    size_t max_head_bytes, size_t max_body_bytes,
    const GCFETCH_Allocator * allocator, GCFETCH_Exchange ** out);

/** @brief Free it. NULL is ignored. */
void gcfetch_exchange_destroy(GCFETCH_Exchange * exchange);

/** @brief The whole request, to be sent once: head and content. */
const uint8_t * gcfetch_exchange_output(
    const GCFETCH_Exchange * exchange, size_t * out_len);

/**
 * @brief Read octets, up to one event.
 *
 * Call again with what was not consumed, and with nothing once all of it was,
 * until the event is ::GCFETCH_EXCHANGE_NONE: the end of a response follows
 * its last octet without another. After an end or a cut, everything is
 * consumed and nothing is read.
 *
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_OOM, with the event a cut.
 */
GCFETCH_Result gcfetch_exchange_feed(GCFETCH_Exchange * exchange,
    const uint8_t * data, size_t len, size_t * out_consumed,
    GCFETCH_ExchangeEvent * out_event);

/** @brief The peer closed its end: the end of a response that is delimited by
 *         that, and otherwise a cut. */
void gcfetch_exchange_finish(
    GCFETCH_Exchange * exchange, GCFETCH_ExchangeEvent * out_event);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GCFETCH_SRC_FETCH_EXCHANGE_H
