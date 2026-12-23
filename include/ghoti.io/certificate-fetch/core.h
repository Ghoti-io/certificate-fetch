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
 * @file core.h
 *
 * Result codes and the version this build reports.
 */

#ifndef GHOTI_IO_GCFETCH_CORE_H
#define GHOTI_IO_GCFETCH_CORE_H

#include <ghoti.io/certificate-fetch/macros.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Result of an operation.
 *
 * Zero is success. ::GCFETCH_RESULT_COUNT closes the enum so that a test can
 * check the string table is complete. This is the vocabulary the Ghoti.io
 * libraries share, in their order, so a value means the same thing in each of
 * them, up to ::GCFETCH_ERR_INTERNAL; ::GCFETCH_ERR_REFUSED after it is one this
 * library adds. A further one is added before ::GCFETCH_RESULT_COUNT, so the
 * values here keep their numbers.
 */
typedef enum {
  GCFETCH_OK = 0,          ///< Operation succeeded.
  GCFETCH_ERR_IO,          ///< A read, a write or an operating-system call failed.
  GCFETCH_ERR_FORMAT,      ///< The input is not in a format this library handles.
  GCFETCH_ERR_UNSUPPORTED, ///< A feature this library does not implement.
  GCFETCH_ERR_LIMIT,       ///< A limit was exceeded; nothing is truncated instead.
  GCFETCH_ERR_CORRUPT,     ///< The format is right and the bytes are wrong.
  GCFETCH_ERR_OOM,         ///< The allocator returned NULL.
  GCFETCH_ERR_INVALID,     ///< A caller-supplied argument is wrong.
  GCFETCH_ERR_INTERNAL,    ///< The library's own invariant failed; a bug.
  GCFETCH_ERR_REFUSED,     ///< Not in the state the call is for; nothing was done.
  GCFETCH_RESULT_COUNT     ///< Number of result codes; not itself one.
} GCFETCH_Result;

/**
 * @brief Convert a result code to a human-readable string.
 *
 * @param result The result code, including a value outside the enum.
 * @return A static description, never NULL; it must not be freed. Every code
 *         has its own, and a value outside the enum is "Unknown error".
 */
GCFETCH_API const char * gcfetch_result_string(GCFETCH_Result result);

/**
 * @brief The version of the library that is linked.
 *
 * ::GCFETCH_VERSION_STRING is the version of the headers a program was
 * compiled against; this is the version of the library it runs with.
 *
 * @return A static string such as "1.2.3", never NULL.
 */
GCFETCH_API const char * gcfetch_version_string(void);

/**
 * @brief The linked library's version, packed as ::GCFETCH_MAKE_VERSION.
 *
 * @return The packed version, which compares with `<` and `==`.
 */
GCFETCH_API unsigned gcfetch_version_number(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GCFETCH_CORE_H
