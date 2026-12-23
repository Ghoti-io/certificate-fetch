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
 * The revocation fetcher's core: one per event loop. It takes what a
 * suspended handshake wants (RFC 5280 section 4.2.1.13 and 6960 appendix A
 * URLs the peer's certificate named), fetches each over a plain `http:`
 * connection, and hands what came back to the handshake. It does no I/O and
 * keeps no clock of its own: the connections, the budget and the calendar
 * are ports the caller supplies, and the caller tells it the time. That is
 * what lets every bound be tested on a virtual clock.
 *
 * The rules (documentation/design.md, "How a fetch works"):
 *
 * - Fetches are shared per loop by (URL, kind, request, bound), counted by
 *   waiter, and one with no waiter left is closed at once. A want that
 *   carries a nonce is never shared.
 * - At most `max_fetches_per_loop` fetches run; a want past that
 *   waits in a FIFO queue under its suspension's clock.
 * - A want's URL gets `url_ms` from the moment the want is
 *   attached to it (a want that joins a fetch already running has its own
 *   clock for it), a suspension `fetch_ms`; at the second every want still open
 *   is made unavailable and the handshake resumes.
 * - Only status 200 is an answer. Any other status, a redirect included, a
 *   head or body past its bound, a body short of its length, or a refused
 *   connection fails that URL and the next is tried, at most
 *   ::GCFETCH_URLS_MAX of them for one want.
 * - What is read counts against the budget and
 *   `max_bytes_in_flight` as it arrives.
 * - Every want is closed (answered or unavailable) before the handshake is
 *   resumed, whatever failed on the way, an allocation included.
 * - A URL whose host is an address literal is judged by the address rule
 *   before it is dialed, and a name by the dialer on each address it
 *   resolves to; the optional allow callback sees the parsed host and port.
 */

#ifndef GHOTI_IO_GCFETCH_SRC_FETCH_FETCH_H
#define GHOTI_IO_GCFETCH_SRC_FETCH_FETCH_H

#include <ghoti.io/certificate-fetch/macros.h>

#include "fetch_internal.h"

#include <ghoti.io/certificate-fetch/fetcher.h>
#include <ghoti.io/net/address.h>
#include <ghoti.io/tls/conn.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * One fetch's connection, as the ports name it: a number the core never
 * gives to a second fetch, so a port that reports for a connection the core
 * has already finished with (a late byte, a reset after a close) is talking
 * about nothing, and is ignored.
 */
typedef struct GCFETCH_ConnId {
  uint64_t id;
} GCFETCH_ConnId;

/** A suspended handshake, as the core sees it. */
typedef struct GCFETCH_Host {
  void * ctx;
  /** What it wants, valid until it is resumed (gtls_conn_revocation_wanted). */
  void (*wanted)(
      void * ctx, const GTLS_RevocationWant ** wants, size_t * count);
  /** Hand in an answer for want @p index (gtls_conn_revocation_answer). */
  GCFETCH_Result (*answer)(void * ctx, size_t index, unsigned kind,
      const void * der, size_t len);
  /** Say nothing could be fetched (gtls_conn_revocation_unavailable). */
  void (*unavailable)(void * ctx, size_t index);
  /** Resume the handshake at calendar second @p now_unix. Every want is
   *  closed. */
  void (*resume)(void * ctx, int64_t now_unix);
  /**
   * Whether the host @p host of @p len octets (an IPv6 literal without its
   * brackets, a name as written) may be fetched from at @p port; 0 refuses
   * that URL and the next is tried. NULL allows every one. It runs before
   * the host is resolved, on the text of the URL's host, so it can name a
   * host an operator knows and cannot judge where a name leads: that is the
   * address rule's, applied by the dialer to each resolved address (see
   * ::GCFETCH_Ports::open).
   */
  int (*allow)(void * ctx, const char * host, size_t len, unsigned port);
} GCFETCH_Host;

/** What the core needs of its surroundings. */
typedef struct GCFETCH_Ports {
  void * ctx;
  /**
   * Start a connection to @p host and @p port, with no TLS. @p ipv6 is set
   * when @p host is an IPv6 literal (without its brackets): it is an
   * address, to be connected to as it is and never resolved as a name. A
   * name is resolved by the dialer, and **every address it resolves to is
   * to be judged by the core's address rule before a connection is made to
   * it**, and the connection made to the address that was
   * checked, not to a second resolution of the name (the URL's host is
   * attacker-chosen text, and a name that resolves to a loopback, private,
   * link-local or metadata address is how a certificate reaches the
   * machine's own network). An address literal in the URL has already been
   * checked by the core.
   *
   * The caller reports the outcome through ::gcfetch_core_connected,
   * ::gcfetch_core_failed and the byte calls, and after ::close reports
   * nothing more. It may report ::gcfetch_core_connected or
   * ::gcfetch_core_failed before this returns (a dial that completes at once);
   * it must not report bytes or the peer's end before it returns, which
   * fails the URL. A result other than ::GCFETCH_OK fails the URL.
   */
  GCFETCH_Result (*open)(void * ctx, const char * host, size_t host_len,
      int ipv6, uint16_t port, GCFETCH_ConnId conn, void ** out_handle);
  /** Send bytes on a connected handle; a failure fails the URL. */
  GCFETCH_Result (*write)(
      void * ctx, void * handle, const uint8_t * data, size_t len);
  /** Close a handle, connected or not. No event follows. */
  void (*close)(void * ctx, void * handle);
  /** Charge @p bytes to the budget; non-zero refuses (the URL fails). */
  int (*charge)(void * ctx, size_t bytes);
  /** Return @p bytes charged. */
  void (*release)(void * ctx, size_t bytes);
  /** Non-zero while the budget is pressed: no fetch is admitted. NULL for no. */
  int (*pressed)(void * ctx);
  /** The calendar, in Unix seconds. */
  int64_t (*wall)(void * ctx);
} GCFETCH_Ports;

/** What the core is made from. */
typedef struct GCFETCH_CoreConfig {
  GCFETCH_Settings settings;
  const GCFETCH_Allocator * allocator;
  GCFETCH_Ports ports;
  /** Which address literals a fetch may connect to; zero is public addresses
   *  only. What a name resolves to is the dialer's to judge, by the same rule. */
  GNIO_AddressRule address_rule;
  /** The `User-Agent` of every request; outlives the core. */
  const char * user_agent;
} GCFETCH_CoreConfig;

typedef struct GCFETCH_Core GCFETCH_Core;
typedef struct GCFETCH_Susp GCFETCH_Susp;

/** What happened. */
typedef struct GCFETCH_CoreStats {
  uint64_t dials;          ///< Connections opened.
  uint64_t shared;         ///< Wants that joined a fetch in flight.
  uint64_t answered;       ///< Wants answered.
  uint64_t unavailable;    ///< Wants made unavailable.
  uint64_t urls_failed;    ///< URLs that failed.
  uint64_t asked;          ///< Wants to be fetched for.
  uint64_t abandoned;      ///< Wants open when their suspension was canceled.
  uint64_t late;           ///< Suspensions whose whole time ran out.
  uint64_t urls_late;      ///< URLs whose own time ran out for a want.
  size_t in_flight;        ///< Fetches running now.
  size_t queued;           ///< Wants waiting for a slot now.
  size_t bytes;            ///< Answer bytes held now.
  size_t suspensions;      ///< Suspensions open now.
} GCFETCH_CoreStats;

/** @brief Make a core. @return ::GCFETCH_OK, ::GCFETCH_ERR_INVALID, ::GCFETCH_ERR_OOM. */
GCFETCH_Result gcfetch_core_create(
    const GCFETCH_CoreConfig * config, GCFETCH_Core ** out);

/**
 * @brief Give a core new settings, between calls into it. A suspension and a
 *        URL already on their clocks keep the deadlines they have; the caps
 *        apply to what is begun from now on.
 *
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_INVALID for NULL or settings that are
 *         refused, and then nothing changed.
 */
GCFETCH_Result gcfetch_core_configure(
    GCFETCH_Core * fetch, const GCFETCH_Settings * settings);

/** @brief Cancel everything and free the core. NULL is ignored. */
void gcfetch_core_destroy(GCFETCH_Core * fetch);

/**
 * @brief Start fetching what a suspended handshake wants, at @p now_ms.
 *
 * @param slot Receives the suspension; the core clears it when the
 *        suspension is over (resumed), so a caller that keeps it must
 *        pass the same address to ::gcfetch_core_cancel.
 * @return ::GCFETCH_OK. A handshake with nothing open, or on which nothing
 *         can be started, is resumed before this returns, and `*slot` is
 *         NULL; ::GCFETCH_ERR_OOM when not even that could be done, in which
 *         case the host was told every want is unavailable and resumed.
 */
GCFETCH_Result gcfetch_core_begin(GCFETCH_Core * fetch, uint64_t now_ms,
    const GCFETCH_Host * host, GCFETCH_Susp ** slot);

/**
 * @brief The connection ended: forget its suspension without telling the
 *        host anything, and cancel every fetch left with no waiter. Safe
 *        from inside any host callback and with a NULL slot.
 *
 * The suspension is over before anything else happens: nothing it asked for
 * is admitted in the slots this frees, and its host is not called. Hosts of
 * other suspensions may be (a want of theirs that was waiting for a slot is
 * dialed now, on the clock @p now_ms). Time never runs backward in the core:
 * a @p now_ms earlier than a time it was already given is taken as that one.
 */
void gcfetch_core_cancel(
    GCFETCH_Core * fetch, uint64_t now_ms, GCFETCH_Susp ** slot);

/** @brief The connection of @p conn is established. */
void gcfetch_core_connected(GCFETCH_Core * fetch, uint64_t now_ms,
    GCFETCH_ConnId conn);
/** @brief The connection failed or was reset. */
void gcfetch_core_failed(GCFETCH_Core * fetch, uint64_t now_ms,
    GCFETCH_ConnId conn);
/** @brief Bytes arrived. */
void gcfetch_core_data(GCFETCH_Core * fetch, uint64_t now_ms,
    GCFETCH_ConnId conn, const void * data, size_t len);
/** @brief The peer closed its end. */
void gcfetch_core_eof(GCFETCH_Core * fetch, uint64_t now_ms,
    GCFETCH_ConnId conn);

/** @brief The earliest time ::gcfetch_core_tick has work, or ::GCFETCH_DEADLINE_NONE. */
uint64_t gcfetch_core_next_deadline(const GCFETCH_Core * fetch);
/**
 * @brief Fail what is past its clock, and admit what waits for the budget.
 *
 * ::gcfetch_core_next_deadline names the next time this has work, which
 * includes the next look at a budget that is pressed.
 */
void gcfetch_core_tick(GCFETCH_Core * fetch, uint64_t now_ms);

/** @brief The counts. */
GCFETCH_CoreStats gcfetch_core_stats(const GCFETCH_Core * fetch);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GCFETCH_SRC_FETCH_FETCH_H
