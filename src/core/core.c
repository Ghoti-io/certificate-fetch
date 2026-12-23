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
 * Result strings.
 */

#include <ghoti.io/certificate-fetch/macros.h>

#include <ghoti.io/certificate-fetch/core.h>

const char * gcfetch_result_string(GCFETCH_Result result) {
  switch (result) {
  case GCFETCH_OK:
    return "No error";
  case GCFETCH_ERR_IO:
    return "I/O error";
  case GCFETCH_ERR_FORMAT:
    return "Invalid format";
  case GCFETCH_ERR_UNSUPPORTED:
    return "Unsupported feature";
  case GCFETCH_ERR_LIMIT:
    return "Limit exceeded";
  case GCFETCH_ERR_CORRUPT:
    return "Corrupt data";
  case GCFETCH_ERR_OOM:
    return "Out of memory";
  case GCFETCH_ERR_INVALID:
    return "Invalid argument";
  case GCFETCH_ERR_INTERNAL:
    return "Internal error";
  case GCFETCH_ERR_REFUSED:
    return "Refused";
  case GCFETCH_RESULT_COUNT:
    break;
  }
  return "Unknown error";
}
