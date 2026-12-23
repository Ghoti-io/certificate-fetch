#!/bin/sh
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate Fetch.
#
# Ghoti.io Certificate Fetch is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# Hold the library to plain HTTP made straight to where a URL leads: no TLS, no
# proxy, and no connection of a pool's or of a client library's.
#
# `net` can do more than this library may, and nothing in a dependency list says
# so. What the library can reach is read off what it was built into: every symbol
# it takes from another Ghoti.io library has to be on the list below, so a call
# to something new is refused until someone has looked at it here. A route and an
# endpoint are fields of a dial's options and not symbols, so the source may not
# name those either.
#
# Usage (from the library root):
#   tools/check-reach.sh LIBRARY   judge a built shared library, and src/
#
# It first judges symbols and lines made up to be refused, and fails unless each
# is.

set -eu
lib=${1:?usage: check-reach.sh LIBRARY}

allowed='
gcert_ocsp_request_url
ghttp_buffer_.*
ghttp_headers_.*
ghttp_limits_default
ghttp_parser_.*
ghttp_request_.*
ghttp_response_.*
ghttp_write_request_head
gnio_address_allowed
gnio_budget_allocator
gnio_budget_pressed
gnio_clock_.*
gnio_conn_close
gnio_conn_destroy
gnio_conn_loop
gnio_conn_tls_resume
gnio_conn_write
gnio_dial_cancel
gnio_dial_name
gnio_dialer_config_default
gnio_dialer_create
gnio_dialer_destroy
gnio_dialer_outstanding
gnio_resolver_judged
gtls_conn_revocation_answer
gtls_conn_revocation_unavailable
gtls_conn_revocation_wanted
'
list=$(printf '%s' "$allowed" | sed '/^$/d' | paste -sd '|')

# The names on stdin that are not allowed: a name with its library's version
# prefix, or as it is written. cutil's are the platform's, and are not judged.
strangers() {
  sed -n 's/^ghotiio_\([a-z0-9_]*\)_\(g[a-z0-9]*_[a-z0-9_]*\)$/\2/p' |
    grep -v '^gcu_' | grep -vxE "$list" || true
}

# The lines on stdin that give a dial an endpoint or a route.
routes() {
  grep -nE '(\.|->)(tls|tls_host|tls_host_len|hops|hop_count)[[:space:]]*=[^=]' ||
    true
}

status=0
fail() {
  printf 'check-reach: %s\n' "$*" >&2
  status=1
}

for name in ghotiio_net_0_gnio_conn_start_tls \
  ghotiio_net_0_gnio_tls_endpoint_create ghotiio_net_0_gnio_proxy_parse \
  ghotiio_net_0_debug_gnio_dial_address ghotiio_tls_0_gtls_conn_new \
  ghotiio_http_client_0_ghcli_pool_get; do
  [ -n "$(printf '%s\n' "$name" | strangers)" ] ||
    { fail "$name was let through, so this certifies nothing"; }
done
[ -z "$(printf 'ghotiio_net_0_gnio_dial_name\n' | strangers)" ] ||
  fail 'a name on the list was refused'
for line in '  o.tls = endpoint;' '  o.hops = &hop;' '  o->hop_count = 1;'; do
  [ -n "$(printf '%s\n' "$line" | routes)" ] ||
    fail "\"$line\" was let through, so this certifies nothing"
done

symbols=$(nm -D --undefined-only "$lib" | awk '{ print $NF }')
count=$(printf '%s\n' "$symbols" | grep -c '^ghotiio_net_' || true)
[ "$count" -gt 0 ] || fail "$lib takes nothing from net, so nothing was judged"
found=$(printf '%s\n' "$symbols" | strangers)
[ -z "$found" ] || fail "$lib calls what it may not:
$found"
found=$(find src -name '*.c' -exec cat {} + | routes)
[ -z "$found" ] || fail "a dial is given an endpoint or a route:
$found"

[ $status -eq 0 ] || exit 1
printf 'check-reach: %s takes %s names from net, and every name it takes from a Ghoti.io library is on the list\n' \
  "$(basename "$lib")" "$count"
