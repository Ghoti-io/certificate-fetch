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
# Make the certificates the fetcher's tests use, in tests/data/revocation/, with
# OpenSSL 3.4 or later. Everything is valid until the end of 2049, and from
# 2020-01-01 but for the OCSP answer, which is from the day it was made. So the
# files may be made again at any date. Each run makes new keys: replace all of
# them together. The tests read no byte of them as a constant.
#
# The URLs name `ocsp.test` and `crl.test`, which the tests answer themselves.
# Every leaf is for toy.test and may be a server's or a client's.
#
#   ca.der            the CA every leaf but one is signed by
#   ca.crl            its list, with `revoked` on it
#   plain             names no URL
#   good              names an OCSP responder and the list
#   revoked           the same, and the list has it
#   ocsp              names the OCSP responder alone
#   ocsp.resp         what that responder answers for it: good
#   mixed             distribution points of an ldap: URL, an https: URL and the
#                     list's http: URL, which is the one to be used
#   ldaponly          a distribution point of an ldap: URL alone
#   literal           a distribution point at 127.0.0.1
#
# A leaf is NAME.der, its certificate, and NAME.pkcs8, its key, both in DER.
#
# Usage (from the library root): tools/make-revocation-fixtures.sh

set -eu
out=$(pwd)/tests/data/revocation
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
cd "$work"
nb=20200101000000Z
na=20491231235959Z
crl=http://crl.test:8080/ca.crl
ocsp=http://ocsp.test:8080/ocsp

key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }

key ca
openssl req -x509 -new -key ca.key -sha256 -subj "/CN=certificate-fetch test CA" \
  -set_serial 1 -not_before $nb -not_after $na \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" -out ca.pem
openssl x509 -in ca.pem -outform der -out "$out/ca.der"

leaf() { # name serial [extension line...]
  name=$1 serial=$2
  shift 2
  key "$name"
  openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr"
  {
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
    printf 'extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:toy.test\n'
    printf 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
    for e in "$@"; do printf '%s\n' "$e"; done
  } > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -sha256 \
    -set_serial "$serial" -not_before $nb -not_after $na -extfile "$name.ext" \
    -out "$name.pem" 2>/dev/null
  openssl x509 -in "$name.pem" -outform der -out "$out/$name.der"
  openssl pkcs8 -topk8 -nocrypt -in "$name.key" -outform der \
    -out "$out/$name.pkcs8"
}

leaf plain 10
leaf good 11 "authorityInfoAccess=OCSP;URI:$ocsp" "crlDistributionPoints=URI:$crl"
leaf revoked 12 "authorityInfoAccess=OCSP;URI:$ocsp" "crlDistributionPoints=URI:$crl"
leaf ocsp 13 "authorityInfoAccess=OCSP;URI:$ocsp"
leaf mixed 14 \
  "crlDistributionPoints=URI:ldap://crl.test/cn=ca,URI:https://crl.test:8443/ca.crl,URI:$crl"
leaf ldaponly 15 "crlDistributionPoints=URI:ldap://crl.test/cn=ca"
leaf literal 16 "crlDistributionPoints=URI:http://127.0.0.1:8080/ca.crl"

# The list, and the index OpenSSL's responder reads.
printf 'R\t%s\t%s\t%s\tunknown\t%s\n' 491231235959Z 200201000000Z 0C /CN=revoked \
  > index.txt
printf 'V\t%s\t\t%s\tunknown\t%s\n' 491231235959Z 0D /CN=ocsp >> index.txt
printf '01\n' > crlnumber
cat > ca.cnf <<'CNF'
[ca]
default_ca = d
[d]
database = index.txt
crlnumber = crlnumber
default_md = sha256
crl_extensions = x
[x]
authorityKeyIdentifier = keyid
CNF
openssl ca -config ca.cnf -gencrl -keyfile ca.key -cert ca.pem \
  -crl_lastupdate $nb -crl_nextupdate $na -out ca.crl.pem 2>/dev/null
openssl crl -in ca.crl.pem -outform der -out "$out/ca.crl"

# OpenSSL signs an answer as of now, and has no way to say otherwise; it is given
# as many days as reach the end of 2049.
days=$(( ($(date -u -d 2049-12-31 +%s) - $(date -u +%s)) / 86400 ))
openssl ocsp -issuer ca.pem -cert ocsp.pem -no_nonce -reqout ocsp.req >/dev/null
openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key \
  -reqin ocsp.req -ndays "$days" -respout "$out/ocsp.resp" >/dev/null
