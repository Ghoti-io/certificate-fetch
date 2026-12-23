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
 * @file namespace.h
 *
 * Maps every public name of this library into its version namespace.
 *
 * Kept in one file rather than beside each declaration: a type rename has to
 * be in effect before any struct tag that uses the name, and an internal
 * header may define such a tag without including the public header that
 * declares the typedef.
 *
 * `make check-symbols` fails if an exported symbol is missing from this list.
 */

#ifndef GHOTI_IO_GCFETCH_NAMESPACE_H
#define GHOTI_IO_GCFETCH_NAMESPACE_H

#include <ghoti.io/certificate-fetch/libver.h>

/// @cond HIDDEN_SYMBOLS

/* Public types. GCU_* names are cutil's, and cutil has already renamed them. */
#define GCFETCH_AllowFn GHOTIIO_CERTIFICATE_FETCH(GCFETCH_AllowFn)
#define GCFETCH_Allocator GHOTIIO_CERTIFICATE_FETCH(GCFETCH_Allocator)
#define GCFETCH_Config GHOTIIO_CERTIFICATE_FETCH(GCFETCH_Config)
#define GCFETCH_Counts GHOTIIO_CERTIFICATE_FETCH(GCFETCH_Counts)
#define GCFETCH_Fetcher GHOTIIO_CERTIFICATE_FETCH(GCFETCH_Fetcher)
#define GCFETCH_Result GHOTIIO_CERTIFICATE_FETCH(GCFETCH_Result)
#define GCFETCH_Settings GHOTIIO_CERTIFICATE_FETCH(GCFETCH_Settings)

/* Public functions. */
#define gcfetch_allocator_default GHOTIIO_CERTIFICATE_FETCH(gcfetch_allocator_default)
#define gcfetch_config_default GHOTIIO_CERTIFICATE_FETCH(gcfetch_config_default)
#define gcfetch_configure GHOTIIO_CERTIFICATE_FETCH(gcfetch_configure)
#define gcfetch_counts GHOTIIO_CERTIFICATE_FETCH(gcfetch_counts)
#define gcfetch_create GHOTIIO_CERTIFICATE_FETCH(gcfetch_create)
#define gcfetch_destroy GHOTIIO_CERTIFICATE_FETCH(gcfetch_destroy)
#define gcfetch_quiesce GHOTIIO_CERTIFICATE_FETCH(gcfetch_quiesce)
#define gcfetch_result_string GHOTIIO_CERTIFICATE_FETCH(gcfetch_result_string)
#define gcfetch_settings_default GHOTIIO_CERTIFICATE_FETCH(gcfetch_settings_default)
#define gcfetch_settings_validate GHOTIIO_CERTIFICATE_FETCH(gcfetch_settings_validate)
#define gcfetch_tls_fetcher GHOTIIO_CERTIFICATE_FETCH(gcfetch_tls_fetcher)
#define gcfetch_version_number GHOTIIO_CERTIFICATE_FETCH(gcfetch_version_number)
#define gcfetch_version_string GHOTIIO_CERTIFICATE_FETCH(gcfetch_version_string)

/// @endcond

#endif // GHOTI_IO_GCFETCH_NAMESPACE_H
