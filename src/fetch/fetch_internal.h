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
 * The revocation fetcher's parts: the `http:` URL reader, the request a want
 * becomes, and (fetch.h) the per-loop fetch core. Nothing here is public: no
 * URL, header or method is a caller's to choose, and a response is bytes that
 * `tls` and `certificate` judge.
 */

#ifndef GHOTI_IO_GCFETCH_SRC_FETCH_FETCH_INTERNAL_H
#define GHOTI_IO_GCFETCH_SRC_FETCH_FETCH_INTERNAL_H

#include <ghoti.io/certificate-fetch/macros.h>

#include <ghoti.io/certificate-fetch/allocator.h>
#include <ghoti.io/certificate-fetch/core.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The longest URL the fetcher reads, and so the longest it writes. */
#define GCFETCH_URL_MAX 2048u
/** The longest host name (RFC 1035 section 2.3.4, without the root dot). */
#define GCFETCH_HOST_MAX 253u
/** RFC 5019 section 5: a GET URL is at most this many octets. */
#define GCFETCH_GET_URL_MAX 255u
/** URLs tried for one want; the 9th and later are never fetched. */
#define GCFETCH_URLS_MAX 8u
/** Fetches one suspended handshake has running at once; the rest of its wants
 *  wait their turn. */
#define GCFETCH_PER_SUSPENSION_MAX 4u
/** Interim (1xx) responses skipped before the final one; a ninth fails the URL. */
#define GCFETCH_INTERIM_MAX 8u
/** How soon a pressed budget is looked at again, in milliseconds. */
#define GCFETCH_RETRY_MS 50u

/**
 * @brief An `http:` URL as the reader found it: pointers into the text it
 *        was given, which must outlive this.
 */
typedef struct GCFETCH_Url {
  const char * host;    ///< The host as written; an IPv6 literal without its brackets.
  size_t host_len;
  int ipv6;             ///< `host` is an IPv6 literal.
  uint16_t port;        ///< 1 to 65535; 80 when the URL gave none.
  int explicit_port;    ///< The URL gave a port.
  const char * authority; ///< The authority as written: `Host` (RFC 9112 section 3.2).
  size_t authority_len;
  const char * path;    ///< The path and query as written; empty when the URL has none.
  size_t path_len;
} GCFETCH_Url;

/**
 * @brief Read an `http:` URL, strictly (documentation/design.md, "The URL
 *        reader").
 *
 * Only the scheme `http` (any case) with an authority; at most
 * ::GCFETCH_URL_MAX octets, every one printable ASCII 0x21 to 0x7E, no
 * backslash and no `#`; no userinfo; a host of 1 to ::GCFETCH_HOST_MAX
 * octets that is a registered name without percent-encoding, a dotted-quad
 * IPv4 address (four decimal octets, no leading zeros; a host whose last
 * label is a number but is not one is refused, so no spelling the resolver
 * would read as an address, `127.1` or `0x7f.1`, gets through as a name) or
 * a bracketed IPv6 address without a zone; a port of decimal 1 to 65535. The
 * path and query are not changed, and are RFC 3986 `path-abempty` and
 * `query`: pchar, `/` and `?`, with well-formed percent-encoding.
 *
 * @param url The URL, not NUL-terminated.
 * @param len Its length.
 * @param[out] out What was read, on success only.
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_INVALID for a URL the fetcher does not
 *         fetch, whatever the reason.
 */
GCFETCH_Result gcfetch_url_parse(
    const char * url, size_t len, GCFETCH_Url * out);

/**
 * @brief Read a dotted-quad IPv4 address (RFC 3986 `IPv4address`).
 * @return 1 and the four octets in @p out, 0 when @p s is not one.
 */
int gcfetch_parse_ipv4(const char * s, size_t n, uint8_t out[4]);

/**
 * @brief Read an IPv6 address (RFC 3986 `IPv6address`, an embedded IPv4
 *        tail allowed, no zone).
 * @return 1 and the sixteen octets in @p out, 0 when @p s is not one.
 */
int gcfetch_parse_ipv6(const char * s, size_t n, uint8_t out[16]);

/**
 * @brief The address a URL's host is, when it is one and not a name.
 * @param url A URL the reader read.
 * @param[out] out The address, with the URL's port; only for a literal.
 * @return 1 for a literal, 0 for a name.
 */
int gcfetch_url_address(const GCFETCH_Url * url, GCU_Socket_Address * out);

/** @brief No deadline. */
#define GCFETCH_DEADLINE_NONE UINT64_MAX

/** @brief What one fetch asks of a responder. */
typedef enum GCFETCH_Kind {
  GCFETCH_KIND_OCSP = 1, ///< An OCSP request (RFC 6960 appendix A.1).
  GCFETCH_KIND_CRL       ///< A CRL (RFC 5280 section 5).
} GCFETCH_Kind;

/** @brief The most fields a fetch request carries. */
#define GCFETCH_FIELDS_MAX 5u

/**
 * @brief The request a URL and a want become: what is given to
 *        ::gcfetch_exchange_create, and the content of a POST.
 *
 * Pointers are into the caller's storage or this struct; valid as long as
 * both are.
 */
typedef struct GCFETCH_Request {
  const char * method;     ///< "GET" or "POST".
  size_t method_len;
  char authority[GCFETCH_HOST_MAX + 2 + 6 + 1]; ///< The `Host` value, NUL-terminated.
  size_t authority_len;
  const char * target;     ///< The request target: path and query, never empty.
  size_t target_len;
  GHTTP_Field fields[GCFETCH_FIELDS_MAX]; ///< Every field but `Host` and the framing.
  size_t field_count;
  const uint8_t * body;    ///< A POST's content; NULL for a GET.
  size_t body_len;
} GCFETCH_Request;

/**
 * @brief Make the request for one URL of a want.
 *
 * An OCSP request (@p kind ::GCFETCH_KIND_OCSP with a non-empty @p request) is
 * a GET of the URL, a slash and the standard base64 of the request when the
 * whole of that, as it is asked for, is at most ::GCFETCH_GET_URL_MAX octets,
 * and a POST of
 * the request to the URL as written otherwise (RFC 5019 section 5, RFC 6960
 * appendix A.1). Everything else is a GET of the URL as written. The fields
 * are `Connection: close`, `User-Agent`, and `Accept` or `Content-Type`:
 * nothing else, no proxy field and no credential.
 *
 * @param url The URL text, as given to ::gcfetch_url_parse; read again
 *        here, so it must be one that passed.
 * @param kind What is fetched.
 * @param request The OCSP request DER; NULL or empty for a CRL.
 * @param request_len Its length.
 * @param user_agent The `User-Agent` value; kept by reference.
 * @param allocator Where the GET's target is built.
 * @param[out] out The request; its target is owned by @p storage.
 * @param[out] storage The memory the target lives in; free with
 *        ::gcfetch_request_free.
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_INVALID (the URL is refused);
 *         ::GCFETCH_ERR_OOM.
 */
GCFETCH_Result gcfetch_request_build(const char * url, size_t url_len,
    GCFETCH_Kind kind, const uint8_t * request, size_t request_len,
    const char * user_agent, const GCFETCH_Allocator * allocator, GCFETCH_Request * out,
    char ** storage);

/** @brief Free what ::gcfetch_request_build kept. NULL is ignored. */
void gcfetch_request_free(const GCFETCH_Allocator * allocator, char * storage);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GCFETCH_SRC_FETCH_FETCH_INTERNAL_H
