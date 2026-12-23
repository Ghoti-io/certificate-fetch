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
 * The fetcher: what a TLS configuration is given so that a handshake suspended
 * for revocation evidence (`GTLS_REVOCATION_FETCH_ON`) has it fetched, and what
 * bounds the fetching.
 *
 * Make one with gcfetch_create(), and set gcfetch_tls_fetcher() as
 * `GNIO_TlsSettings::fetcher` of each configuration that is to use it, for
 * servers and clients alike. One fetcher serves any number of configurations and
 * event loops. It asks nothing else of the application, and offers no way to make
 * a request of one's own.
 *
 * Every fetch is plain HTTP, made straight to the address the certificate names:
 * no TLS, no proxy and no connection kept for another use. Nothing fetched is
 * believed for the way it arrived. The handshake that asked judges each answer,
 * and what an answer proves is kept in the configuration's own revocation store,
 * not here.
 *
 * A certificate chooses the hosts that are asked for its evidence, and a host
 * chooses what it answers and how slowly. So everything a fetch may use has a
 * bound: its time, its size, and how many run at once.
 */

#ifndef GHOTI_IO_GCFETCH_FETCHER_H
#define GHOTI_IO_GCFETCH_FETCHER_H

#include <ghoti.io/certificate-fetch/macros.h>

#include <ghoti.io/certificate-fetch/core.h>

#include <ghoti.io/certificate-fetch/allocator.h>

#include <ghoti.io/net/address.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/resolve.h>
#include <ghoti.io/net/tls.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief The bounds on fetching. Fill one with ::gcfetch_settings_default and
 *        change what you need.
 */
typedef struct GCFETCH_Settings {
  /**
   * Answers (OCSP responses and CRLs) being fetched at once, in bytes, over
   * every event loop. They count against the memory budget too.
   */
  size_t max_bytes_in_flight;
  /**
   * The largest CRL fetched, in bytes. Not above
   * ::GCFETCH_Settings::max_bytes_in_flight: a larger one could never be held.
   */
  size_t max_crl_bytes;
  /** Fetches in progress at once on one event loop. A further one waits for a
   *  free slot within its own deadline. */
  size_t max_fetches_per_loop;
  /**
   * The head of a response (its status line and fields), in bytes. A longer
   * one fails the URL it came from, and the next is tried. At least
   * ::GCFETCH_RESPONSE_HEAD_MIN and at most ::GCFETCH_RESPONSE_HEAD_MAX.
   */
  size_t max_response_head_bytes;
  /**
   * One suspended handshake's fetches, all URLs together, in milliseconds.
   * The connection's own handshake timeout goes on while it waits, so a value
   * that does not fit inside that one is never reached.
   */
  uint32_t fetch_ms;
  /** One URL's fetch, in milliseconds. Not above
   *  ::GCFETCH_Settings::fetch_ms. */
  uint32_t url_ms;
} GCFETCH_Settings;

/** Default for GCFETCH_Settings::max_bytes_in_flight: 32 MiB. */
#define GCFETCH_DEFAULT_MAX_BYTES_IN_FLIGHT ((size_t)32 << 20)
/** Default for GCFETCH_Settings::max_crl_bytes: 8 MiB. */
#define GCFETCH_DEFAULT_MAX_CRL_BYTES ((size_t)8 << 20)
/** Default for GCFETCH_Settings::max_fetches_per_loop. */
#define GCFETCH_DEFAULT_MAX_FETCHES_PER_LOOP ((size_t)64)
/** Default for GCFETCH_Settings::max_response_head_bytes: 8 KiB. */
#define GCFETCH_DEFAULT_MAX_RESPONSE_HEAD_BYTES ((size_t)8 << 10)
/** The least GCFETCH_Settings::max_response_head_bytes: 1 KiB. */
#define GCFETCH_RESPONSE_HEAD_MIN ((size_t)1 << 10)
/** The most GCFETCH_Settings::max_response_head_bytes: 64 KiB. */
#define GCFETCH_RESPONSE_HEAD_MAX ((size_t)64 << 10)
/** Default for GCFETCH_Settings::fetch_ms: 4 s. */
#define GCFETCH_DEFAULT_FETCH_MS 4000u
/** Default for GCFETCH_Settings::url_ms: 2 s. */
#define GCFETCH_DEFAULT_URL_MS 2000u

/** @brief Set every field to its default. NULL is ignored. */
GCFETCH_API void gcfetch_settings_default(GCFETCH_Settings * settings);

/**
 * @brief Whether the settings can be used.
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_INVALID for NULL, a field of zero (no
 *         bound is turned off that way), a field past what its description
 *         allows, or a bound that another one keeps from being reached.
 */
GCFETCH_API GCFETCH_Result gcfetch_settings_validate(
    const GCFETCH_Settings * settings);

/** @brief A fetcher; opaque. */
typedef struct GCFETCH_Fetcher GCFETCH_Fetcher;

/**
 * @brief Whether a host may be fetched from.
 *
 * Called with the host and port of a URL before the host is looked up, on the
 * thread of the event loop whose handshake is waiting, so for several loops at
 * once. Must not block, and must not call the fetcher.
 *
 * It sees the text a certificate carries, and cannot judge where a name leads:
 * that is ::GCFETCH_Config::address_rule, which applies whatever this says.
 *
 * @param user ::GCFETCH_Config::allow_user.
 * @param host The host, not terminated: a name as written, or an address, an
 *        IPv6 one without its brackets.
 * @param len Its length.
 * @param port The port.
 * @return Non-zero to allow it; 0 to pass over this URL and go on to the next.
 */
typedef int (*GCFETCH_AllowFn)(
    void * user, const char * host, size_t len, unsigned port);

/** The longest GCFETCH_Config::user_agent, in bytes. */
#define GCFETCH_USER_AGENT_MAX 255
/** The `User-Agent` of a fetcher that is given none. */
#define GCFETCH_DEFAULT_USER_AGENT "ghoti.io-certificate-fetch"

/**
 * @brief What a fetcher is made from. Fill one with ::gcfetch_config_default,
 *        set `budget`, and change what you need.
 */
typedef struct GCFETCH_Config {
  /** Where the fetcher's own record comes from; NULL is
   *  gcfetch_allocator_default(). Outlives the fetcher. */
  const GCFETCH_Allocator * allocator;
  /**
   * Required: what the work of fetching is allocated from and counted against,
   * the connections and the answers included. No fetch begins while it is
   * pressed. Usually the server's (gnio_server_budget()) or the dialer's.
   * Outlives the fetcher's use of it, which is over once gcfetch_quiesce()
   * returns 0 with no connection left to give it work.
   */
  GNIO_Budget * budget;
  /** The bounds. */
  GCFETCH_Settings settings;
  /**
   * The addresses a fetch may connect to beyond public ones; zero is public
   * addresses only. An address in a URL is judged before it is connected to. A
   * name is judged by every address it leads to, and one that is refused
   * refuses the name.
   */
  GNIO_AddressRule address_rule;
  /** Asked about each host first; NULL allows every one. */
  GCFETCH_AllowFn allow;
  /** Passed to `allow`. */
  void * allow_user;
  /**
   * What looks names up; copied. NULL is the system's resolver. Its answers are
   * judged by `address_rule` like any other. Unless `own_resolver` is set it
   * outlives the fetcher.
   */
  const GNIO_Resolver * resolver;
  /** The fetcher destroys `resolver` when it is destroyed. A gcfetch_create()
   *  that fails leaves the resolver to the caller. */
  bool own_resolver;
  /**
   * The `User-Agent` of every request; copied. NULL is
   * ::GCFETCH_DEFAULT_USER_AGENT. From 1 to ::GCFETCH_USER_AGENT_MAX printable
   * ASCII characters, neither beginning nor ending with a space.
   */
  const char * user_agent;
} GCFETCH_Config;

/** @brief Set every field to its default, with no budget. NULL is ignored. */
GCFETCH_API void gcfetch_config_default(GCFETCH_Config * config);

/**
 * @brief Make a fetcher. It connects to nothing, and makes no resolver of its
 *        own, until there is something to fetch.
 *
 * @param config What to make it from; read during the call only.
 * @param out_fetcher Receives the fetcher, or NULL.
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_INVALID for a NULL argument, no budget,
 *         settings gcfetch_settings_validate() refuses, a `user_agent` that is
 *         not as described, or a resolver without a `start` or a `cancel`, or to
 *         be owned without a `destroy`; ::GCFETCH_ERR_OOM.
 */
GCFETCH_API GCFETCH_Result gcfetch_create(
    const GCFETCH_Config * config, GCFETCH_Fetcher ** out_fetcher);

/**
 * @brief The fetcher, as a TLS configuration takes it
 *        (`GNIO_TlsSettings::fetcher`).
 *
 * It works on the connections of `net`'s listeners and dialers, on the loop each
 * runs on (gnio_conn_loop()). The handshake of a connection on no loop goes on at
 * once with nothing fetched.
 *
 * @return Valid until the fetcher is destroyed; NULL for NULL.
 */
GCFETCH_API const GNIO_TlsFetcher * gcfetch_tls_fetcher(
    const GCFETCH_Fetcher * fetcher);

/**
 * @brief Take new bounds, from any thread, while fetches run.
 *
 * ::GCFETCH_Settings::max_bytes_in_flight applies at once. The rest applies to
 * the next handshake that is suspended: one already waiting keeps its deadlines,
 * and no fetch is ended.
 *
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_INVALID for NULL, or settings
 *         gcfetch_settings_validate() refuses, and then nothing changed.
 */
GCFETCH_API GCFETCH_Result gcfetch_configure(
    GCFETCH_Fetcher * fetcher, const GCFETCH_Settings * settings);

/**
 * @brief Give back what an idle fetcher keeps of its budget, and say whether it
 *        is idle. From any thread.
 *
 * For an owner that has to see its budget empty before it destroys it: end the
 * connections that use the fetcher, run their loops, and call this until it
 * returns 0. The fetcher can go on being used afterwards.
 *
 * @return How many event loops and dials the fetcher still has work on; 0 when
 *         it holds nothing of the budget. 0 for NULL.
 */
GCFETCH_API size_t gcfetch_quiesce(GCFETCH_Fetcher * fetcher);

/**
 * @brief Destroy a fetcher that has nothing in progress.
 *
 * No connection may be started under a configuration that still names it, and
 * no other call into it may be running.
 *
 * @param fetcher The fetcher; NULL does nothing.
 * @param out_outstanding Receives what gcfetch_quiesce() returns; may be NULL.
 * @return ::GCFETCH_OK; ::GCFETCH_ERR_REFUSED while it has work, and then the
 *         fetcher is as it was.
 */
GCFETCH_API GCFETCH_Result gcfetch_destroy(
    GCFETCH_Fetcher * fetcher, size_t * out_outstanding);

/**
 * @brief What a fetcher has done since it was made.
 *
 * A question is one piece of evidence that one handshake asked for. Each ends
 * as `answered`, `unavailable` or `abandoned`, so `asked` less those three is
 * what is waiting.
 */
typedef struct GCFETCH_Counts {
  uint64_t asked;          ///< Questions.
  uint64_t answered;       ///< Given an answer, which the handshake then judged.
  uint64_t unavailable;    ///< Ended without one.
  uint64_t abandoned;      ///< Still open when their connection ended.
  uint64_t shared;         ///< Joined a fetch another question had begun.
  uint64_t dials;          ///< Connections begun.
  uint64_t fetch_timeouts; ///< Handshakes that reached GCFETCH_Settings::fetch_ms.
  uint64_t url_timeouts;   ///< URLs that reached GCFETCH_Settings::url_ms.
} GCFETCH_Counts;

/**
 * @brief Read the counts, from any thread. Each is read whole, and none goes
 *        down; they are not read at one instant.
 *
 * @param fetcher The fetcher; NULL reads zeros.
 * @param out Receives them; NULL does nothing.
 */
GCFETCH_API void gcfetch_counts(
    const GCFETCH_Fetcher * fetcher, GCFETCH_Counts * out);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GCFETCH_FETCHER_H
