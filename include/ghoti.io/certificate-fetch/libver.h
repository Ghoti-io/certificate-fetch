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
 * @file libver.h
 *
 * Version numbering and the symbol namespace for the Ghoti.io Certificate Fetch
 * library.
 *
 * Every exported symbol carries a per-version token so that two versions of
 * this library can be loaded into one process without the dynamic linker
 * binding one caller to the other version's implementation.
 */

#ifndef GHOTI_IO_GCFETCH_LIBVER_H
#define GHOTI_IO_GCFETCH_LIBVER_H

/**
 * GHOTIIO_CERTIFICATE_FETCH_NAME and GHOTIIO_CERTIFICATE_FETCH_VERSION come from here.
 * They are generated at build time from the Makefile's BRANCH, so that the
 * token inside every exported symbol is the same one that names the .pc file,
 * the install directory and the shared library.
 */
#include <ghoti.io/certificate-fetch/libver_gen.h>

/**
 * Produce the namespaced form of an identifier.
 *
 * @param NAME The identifier to prefix with GHOTIIO_CERTIFICATE_FETCH_NAME.
 */
#define GHOTIIO_CERTIFICATE_FETCH(NAME)                                              \
  GHOTIIO_CERTIFICATE_FETCH_RENAME(GHOTIIO_CERTIFICATE_FETCH_NAME, _##NAME)

/** Helper.  Concatenation needs two levels of expansion. */
#define GHOTIIO_CERTIFICATE_FETCH_RENAME_INNER(a, b) a##b

/** Helper.  Concatenation needs two levels of expansion. */
#define GHOTIIO_CERTIFICATE_FETCH_RENAME(a, b)                                       \
  GHOTIIO_CERTIFICATE_FETCH_RENAME_INNER(a, b)


//-----------------------------------------------------------------------------
// Version
//-----------------------------------------------------------------------------
//
// The numbers come from libver_gen.h, which the Makefile writes from
// MAJOR_VERSION and MINOR_VERSION. Writing them out here instead is correct
// only until someone bumps the Makefile, at which point the soname, the .pc
// Version: and the install directory all move and these do not.

/** This build's major version. */
#define GCFETCH_VERSION_MAJOR GHOTIIO_CERTIFICATE_FETCH_VERSION_MAJOR
/** This build's minor version. */
#define GCFETCH_VERSION_MINOR GHOTIIO_CERTIFICATE_FETCH_VERSION_MINOR
/** This build's patch version. */
#define GCFETCH_VERSION_PATCH GHOTIIO_CERTIFICATE_FETCH_VERSION_PATCH
/** This build's version as a string, e.g. "1.2.3" or "1.2.3-dev". */
#define GCFETCH_VERSION_STRING GHOTIIO_CERTIFICATE_FETCH_VERSION

/**
 * Pack a version into one comparable integer, one byte per component.
 *
 * This is libcurl's LIBCURL_VERSION_NUM layout, which is the common spelling
 * across C libraries: 1.2.3 becomes 0x010203, and a plain `<` compares two
 * versions correctly. Every library in the suite uses it, so a consumer
 * checking one checks them all the same way.
 */
#define GCFETCH_MAKE_VERSION(major, minor, patch)                                \
  ((((unsigned)(major)) << 16) | (((unsigned)(minor)) << 8) |                  \
      ((unsigned)(patch)))

/** This build's version, packed. Compare against GCFETCH_MAKE_VERSION(1, 2,
 * 3). */
#define GCFETCH_VERSION_NUMBER                                                   \
  GCFETCH_MAKE_VERSION(GCFETCH_VERSION_MAJOR, GCFETCH_VERSION_MINOR,                 \
      GCFETCH_VERSION_PATCH)

#endif // GHOTI_IO_GCFETCH_LIBVER_H
