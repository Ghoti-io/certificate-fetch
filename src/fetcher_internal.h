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
 * What a fetcher is holding, for the library's own tests.
 */

#ifndef GHOTI_IO_GCFETCH_SRC_FETCHER_INTERNAL_H
#define GHOTI_IO_GCFETCH_SRC_FETCHER_INTERNAL_H

#include <ghoti.io/certificate-fetch/macros.h>

#include <ghoti.io/certificate-fetch/fetcher.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What a fetcher holds at one moment. */
typedef struct GCFETCH_FetcherState {
  size_t loops;     ///< Loops with a handshake, a fetch, a dial or a timer.
  size_t suspended; ///< Handshakes waiting, over those loops.
  size_t dials;     ///< Dials the dialer has not released.
  size_t bytes;     ///< Answer bytes held.
  const void * a_loop; ///< One loop's record, to know its memory by, or NULL.
} GCFETCH_FetcherState;

/** @brief What @p fetcher holds now. `suspended` is exact only on the thread
 *         that runs the loops. */
GCFETCH_FetcherState gcfetch_state(GCFETCH_Fetcher * fetcher);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GCFETCH_SRC_FETCHER_INTERNAL_H
