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
 * The bounds on fetching: their defaults, and which are refused.
 */

#include <ghoti.io/certificate-fetch/macros.h>

#include <ghoti.io/certificate-fetch/fetcher.h>

void gcfetch_settings_default(GCFETCH_Settings * settings) {
  if (settings == NULL) {
    return;
  }
  settings->max_bytes_in_flight = GCFETCH_DEFAULT_MAX_BYTES_IN_FLIGHT;
  settings->max_crl_bytes = GCFETCH_DEFAULT_MAX_CRL_BYTES;
  settings->max_fetches_per_loop = GCFETCH_DEFAULT_MAX_FETCHES_PER_LOOP;
  settings->max_response_head_bytes = GCFETCH_DEFAULT_MAX_RESPONSE_HEAD_BYTES;
  settings->fetch_ms = GCFETCH_DEFAULT_FETCH_MS;
  settings->url_ms = GCFETCH_DEFAULT_URL_MS;
}

GCFETCH_Result gcfetch_settings_validate(const GCFETCH_Settings * settings) {
  if (settings == NULL || settings->max_bytes_in_flight == 0 ||
      settings->max_crl_bytes == 0 || settings->max_fetches_per_loop == 0 ||
      settings->fetch_ms == 0 || settings->url_ms == 0) {
    return GCFETCH_ERR_INVALID;
  }
  // A CRL larger than everything that may be in flight could never be held,
  // so a fetch of one would always fail: say so now instead.
  if (settings->max_crl_bytes > settings->max_bytes_in_flight) {
    return GCFETCH_ERR_INVALID;
  }
  // Room for a status line and a few fields, and no more than a parser should
  // be asked to hold for a peer the certificate chose.
  if (settings->max_response_head_bytes < GCFETCH_RESPONSE_HEAD_MIN ||
      settings->max_response_head_bytes > GCFETCH_RESPONSE_HEAD_MAX) {
    return GCFETCH_ERR_INVALID;
  }
  // One URL's fetch has to fit in the suspension's, or its bound would never
  // be the one that fires.
  if (settings->url_ms > settings->fetch_ms) {
    return GCFETCH_ERR_INVALID;
  }
  return GCFETCH_OK;
}
