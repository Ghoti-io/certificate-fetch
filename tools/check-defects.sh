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
# check-defects: show that the tests turn red for each planted defect.
#
# A gate that has never been seen to fail is not known to be a gate. This
# copies the tree, plants one defect in the copy by an exact textual edit,
# builds it and runs the one test program (or the fuzz replay) written to
# catch it, and requires that the run FAIL and that the failure name the test
# (or the fuzz invariant) written for that defect. It first runs the unpatched
# copy, which must pass: if the control fails, every "caught" below would only
# be a build broken for another reason.
#
# The edit is checked, not assumed. A patch whose anchor text has been
# re-wrapped or renamed matches nothing and would leave a pristine copy that
# passes - reported as a surviving defect, which looks like a gap in the tests
# and is a stale patch - so an anchor that does not match exactly once is its
# own error, named as such.
#
# The verdict is the last thing in this file, and tools/check-defects-selftest.sh
# (a prerequisite of `make test`) shows that a plant at the very end, and a
# plant that fails, turn it red.
#
# This file is the library's plant list: each `plant` line below is one defect
# the tests are known to catch. documentation/design.md, "Plants", says what
# each one stands for.
#
# The plants run on parallel workers. Each plant gets a copy of the finished
# control, build directory included, so no two share a file, and the copy is
# deleted as soon as its run ends (its log is kept until the gate ends): the
# gate holds the control and one tree per worker on disk, never one per plant.
# The `plant` lines below only queue; the queue runs after the last of them.
# Results are printed whole, in the order the plants are listed. A plant with no
# result (its worker died, or its result was lost) did not run, and that is a
# failure. With more than one worker the unpatched copy is also run again for
# each test program, in among the plants and so under the same load: a test
# that fails there is one that could have "caught" a defect it cannot see.
#
# Usage (from the library root, by `make check-defects`):
#   tools/check-defects.sh <make> <build-dir> <exe-extension> [make arguments...]
# The make arguments (PREFIX=..., BUILD=...) are passed to every nested make.
#
# Environment:
#   GHOTI_PLANT_WORKERS   plants run at once. Default: half the CPUs this
#                         process may use, fewer if the memory available (the
#                         machine's, or a control group's limit) does not hold
#                         that many at GHOTI_PLANT_WORKER_MIB each with 1 GiB
#                         to spare; at least 1. Set 1 to run one at a time.
#                         A cap this script cannot read, such as one enforced
#                         by watching resident sizes, needs it set by hand.
#   GHOTI_PLANT_WORKER_MIB  memory one worker is allowed for, default 1024.
#   GHOTI_CHECK_JOBS      the nested makes' -j; `make check-defects` passes
#                         the outer make's own -j. Capped at 4; a plant's
#                         make is also held to the CPUs divided by the
#                         workers (never below 1).
#   GHOTI_PLANT_TIMEOUT   seconds one run (the control, or one plant) may
#                         take; default 900. A run that takes longer is a
#                         failure of this gate, never a pass: a plant that
#                         makes the code hang has not been shown to turn the
#                         tests red, and a hung control proves nothing.
#   GHOTI_PLANT_ONLY      shell patterns, separated by spaces: only the plants
#                         whose names match one are run, and the gate says how many it skipped.
#                         For trying new plants; the gate is the full list.
#                         A pattern that matches no plant is an error.

set -u

MAKE_CMD="${1:?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
BUILD_DIR="${2:?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
EXE="${3?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
shift 3
JOBS=${GHOTI_CHECK_JOBS:-1}
case $JOBS in
  ''|*[!0-9]*) JOBS=1 ;;
esac
[ "$JOBS" -gt 4 ] && JOBS=4
[ "$JOBS" -lt 1 ] && JOBS=1
# Kept in a variable: inside a function "$@" is the function's own arguments.
EXTRA="$*"
LIMIT=${GHOTI_PLANT_TIMEOUT:-900}

# Run a command with the time limit, where the platform has `timeout`; exit
# status 124 means it was stopped at the limit.
bounded() {
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 10 "$LIMIT" "$@"
  else
    "$@"
  fi
}

# The CPUs this process may use: its affinity, cut to a control group's quota.
cpu_count() {
  n=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
  if [ -r /sys/fs/cgroup/cpu.max ]; then
    read -r quota period < /sys/fs/cgroup/cpu.max
    case $quota in
      ''|*[!0-9]*) ;;
      *) q=$((quota / period)); [ "$q" -lt "$n" ] && n=$q ;;
    esac
  fi
  [ "$n" -ge 1 ] || n=1
  echo "$n"
}

# MiB that can still be allocated: the machine's MemAvailable, or less if a
# control group above this process has less room (its limit, less what it
# holds that cannot be reclaimed). Prints 0 when neither can be read.
available_mib() {
  have=$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null)
  have=${have:-0}
  group=$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)
  dir="/sys/fs/cgroup${group%/}"
  while :; do
    if [ -r "$dir/memory.max" ]; then
      limit=$(cat "$dir/memory.max")
      if [ "$limit" != max ]; then
        used=$(cat "$dir/memory.current")
        idle=$(awk '$1 == "inactive_file" { print $2 }' "$dir/memory.stat")
        room=$(( (limit - used + ${idle:-0}) / 1048576 ))
        [ "$room" -lt "$have" ] && have=$room
      fi
    fi
    [ "$dir" = /sys/fs/cgroup ] && break
    dir=${dir%/*}
    case $dir in /sys/fs/cgroup*) ;; *) break ;; esac
  done
  echo "$have"
}

CPUS=$(cpu_count)
WORKERS=${GHOTI_PLANT_WORKERS:-}
if [ -z "$WORKERS" ]; then
  per=${GHOTI_PLANT_WORKER_MIB:-1024}
  case $per in
    ''|*[!0-9]*|0*)
      printf 'check-defects: GHOTI_PLANT_WORKER_MIB is not a positive number: %s\n' "$per" >&2
      exit 2 ;;
  esac
  WORKERS=$((CPUS / 2))
  fit=$(( ($(available_mib) - 1024) / per ))
  [ "$fit" -lt "$WORKERS" ] && WORKERS=$fit
  [ "$WORKERS" -ge 1 ] || WORKERS=1
fi
case $WORKERS in
  ''|*[!0-9]*|0*)
    printf 'check-defects: GHOTI_PLANT_WORKERS is not a positive number: %s\n' "$WORKERS" >&2
    exit 2 ;;
esac
# The control runs alone, so it is not held to a worker's share.
CARGS="-j$JOBS $EXTRA"
share=$((CPUS / WORKERS))
[ "$share" -ge 1 ] || share=1
[ "$JOBS" -gt "$share" ] && JOBS=$share
MARGS="-j$JOBS $EXTRA"

# The parent make's flags (a jobserver whose descriptors this shell does not
# have, -j, variable overrides) would only confuse the nested makes; what they
# need is passed in MARGS.
unset MAKEFLAGS MFLAGS

ROOT=$(pwd)
SCRATCH="$ROOT/build/defects"
rm -rf "$SCRATCH"
mkdir -p "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT

# A copy of everything the build reads, and NOT of the build tree: this gate
# runs as a prerequisite of `make test`, so under -j the original tree can be
# half written while it is copied. The control builds from nothing in its own
# directory, and each defect copies the finished control.
copy_tree() {
  dest=$1
  mkdir -p "$dest"
  for d in src include tests tools pkgconfig documentation examples; do
    [ -e "$ROOT/$d" ] && cp -a "$ROOT/$d" "$dest/"
  done
  cp -a "$ROOT/Makefile" "$ROOT/Doxyfile" "$dest/"
}

fail=0

copy_tree "$SCRATCH/control"
if ! ( cd "$SCRATCH/control" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= $CARGS \
    && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $CARGS ) \
    > "$SCRATCH/control.log" 2>&1; then
  printf 'check-defects: the CONTROL (unpatched) copy fails its own tests (or\n' >&2
  printf 'passed the %ss limit), so no\n' "$LIMIT" >&2
  printf 'result below would mean anything. Its log:\n' >&2
  tail -40 "$SCRATCH/control.log" >&2
  exit 1
fi
printf 'check-defects: control passes\n'

# plant <name> <file> <program> <expected failure> <old> <new> [<old> <new>]...
#
# Each <old> must occur exactly once in <file> when its edit is applied; the
# edits are applied in order, so one plant can add a field and use it.
#
# <program> is a unit-test executable, whose <expected failure> is the name of
# the test that must fail, or `fuzz-replay`, whose <expected failure> is the
# invariant message the fuzz harness prints before it aborts. Only that one
# program is run: `make test` stops at the first executable that fails, so a
# defect that breaks an earlier one as well would otherwise never reach the
# test named for it.
#
# An <expected failure> of the form `Suite.Test @ tag` names one assertion:
# the defect is caught only if the run prints `[check: tag]`, which that
# assertion, and no other, carries in its failure message. A test can fail
# at a precondition, or together with others for a reason that has nothing
# to do with the defect; naming the assertion rules that out. It also holds
# when the defect then crashes the program, which prints no FAILED line
# (the tests' allocator poisons freed memory, so a read after free faults).
QUEUE="$SCRATCH/.queue"
mkdir "$QUEUE"
queued=0
controlled=''
skipped=0
total=0
caught=0
failed_plants=0
plant() {
  name=$1 file=$2 exe=$3 expect=$4
  shift 4
  total=$((total + 1))
  if [ -n "${GHOTI_PLANT_ONLY:-}" ]; then
    wanted=0
    n_only=0
    for only in $GHOTI_PLANT_ONLY; do
      n_only=$((n_only + 1))
      # shellcheck disable=SC2254
      case $name in
        $only) wanted=1; : > "$QUEUE/only.$n_only" ;;
      esac
    done
    if [ $wanted -eq 0 ]; then
      skipped=$((skipped + 1))
      return
    fi
  fi
  case $expect in
    *" @ "*)
      tag="[check: ${expect#* @ }]"
      uses=$(cat "$ROOT"/tests/*.h "$ROOT"/tests/unit/*.cpp | grep -F -c -- "$tag")
      if [ "$uses" -ne 1 ]; then
        printf 'check-defects: %s: %s is in the tests %s times, not once, so a match would not name one assertion\n' \
          "$name" "$tag" "$uses" >&2
        failed_plants=$((failed_plants + 1)); fail=1
        return
      fi
      ;;
  esac
  # A plant's tree and log carry its name, and two can be on the go at once.
  if [ -e "$QUEUE/name.$name" ]; then
    printf 'check-defects: %s: two plants have this name\n' "$name" >&2
    failed_plants=$((failed_plants + 1)); fail=1
    return
  fi
  : > "$QUEUE/name.$name"
  # With several workers, the unpatched copy also runs each test program
  # once, just ahead of the first plant that needs it.
  if [ "$WORKERS" -gt 1 ]; then
    case " $controlled " in
      *" $exe "*) ;;
      *)
        controlled="$controlled $exe"
        enqueue "control-load-$exe" "" "$exe" ""
        ;;
    esac
  fi
  enqueue "$name" "$file" "$exe" "$expect" "$@"
}

# enqueue <name> <file> <program> <expected failure> [<old> <new>]...
# Each edit goes to a file of its own, byte for byte.
enqueue() {
  queued=$((queued + 1))
  q="$QUEUE/$queued"
  mkdir "$q"
  printf '%s\n' "$1" "$2" "$3" "$4" > "$q/meta"
  shift 4
  edits=0
  for edit in "$@"; do
    edits=$((edits + 1))
    printf '%s' "$edit" > "$q/edit.$edits"
  done
  echo "$edits" >> "$q/meta"
}

# Run queued item $1 in a tree of its own. Status 0: the plant was caught (or
# the unpatched copy passed); 1: anything else, said on stderr.
run_one() {
  { IFS= read -r name; IFS= read -r file; IFS= read -r exe
    IFS= read -r expect; IFS= read -r edits; } < "$QUEUE/$1/meta"
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  if [ -n "$file" ]; then
    python3 - "$dir/$file" "$QUEUE/$1" "$edits" <<'PY'
import sys
path, queued, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
if not count or count % 2:
    sys.stderr.write("edits come in <old> <new> pairs\n")
    sys.exit(3)
edits = [open("%s/edit.%d" % (queued, n), newline="").read()
         for n in range(1, count + 1)]
text = open(path).read()
for old, new in zip(edits[0::2], edits[1::2]):
    if text.count(old) != 1:
        sys.stderr.write("anchor matched %d times in %s\n" % (text.count(old), path))
        sys.exit(3)
    text = text.replace(old, new)
open(path, "w").write(text)
PY
    rc=$?
    if [ $rc -ne 0 ]; then
      printf 'check-defects: %s: THE PATCH DID NOT APPLY (stale anchor), nothing was tested\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    if cmp -s "$ROOT/$file" "$dir/$file"; then
      printf 'check-defects: %s: the patched file equals the original\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    # A fresh timestamp, so that make rebuilds the object whatever the clock.
    touch "$dir/$file"
  fi
  if [ "$exe" = fuzz-replay ]; then
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="invariant: $expect"
  else
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= \
        TEST_EXECUTABLES="$BUILD_DIR/apps/$exe$EXE" $MARGS ) > "$dir.log" 2>&1
    rc=$?
    case $expect in
      *" @ "*) pattern="\[check: ${expect#* @ }\]" ;;
      *) pattern="FAILED.*$expect" ;;
    esac
  fi
  ok=1
  if [ -z "$file" ]; then
    if [ $rc -eq 0 ]; then
      printf 'check-defects: control under load: %s passes\n' "$exe"
      ok=0
    else
      printf '\033[0;31mcheck-defects: control under load: %s fails with no defect planted (exit %s), so what it "catches" proves nothing\033[0m\n' \
        "$exe" "$rc" >&2
      tail -40 "$dir.log" >&2
    fi
  elif [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
    printf '\033[0;31mcheck-defects: %s: %s did not finish in %ss; a hang is not a caught defect\033[0m\n' \
      "$name" "$exe" "$LIMIT" >&2
  elif [ $rc -eq 0 ]; then
    printf '\033[0;31mcheck-defects: %s: %s PASSED with the defect planted\033[0m\n' "$name" "$exe" >&2
  elif grep -q -- "$pattern" "$dir.log"; then
    ok=0
    # What the plant made fail, so a plant caught only by a test's
    # precondition, or by a whole family of tests at once, shows here.
    if [ "$exe" = fuzz-replay ]; then
      printf 'check-defects: %s: caught by %s\n' "$name" "$expect"
    else
      failed=$(grep -o '^\[  FAILED  \] [A-Za-z0-9_/]*\.[A-Za-z0-9_/]*' "$dir.log" |
        sort -u | wc -l | tr -d ' ')
      first=$(grep -m1 -o '[A-Za-z0-9_./-]*:[0-9]*: Failure' "$dir.log" |
        sed 's/: Failure$//')
      printf 'check-defects: %s: caught by %s (%s tests failed; first failure at %s)\n' \
        "$name" "$expect" "$failed" "${first:-none, the program ended}"
    fi
  else
    printf '\033[0;31mcheck-defects: %s: the run failed, but not in %s - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
  fi
  rm -rf "$dir"
  return $ok
}

# A worker takes queued items until none is left unclaimed; mkdir makes the
# claim, so that each item goes to one worker. Its output is kept whole, and
# the status file, renamed into place last, is what says the item ran.
worker() {
  exec < /dev/null
  item=0
  while [ "$item" -lt "$queued" ] && [ ! -e "$QUEUE/stop" ]; do
    item=$((item + 1))
    [ -d "$QUEUE/$item/claim" ] && continue
    mkdir "$QUEUE/$item/claim" 2>/dev/null || continue
    run_one "$item" > "$QUEUE/$item/out" 2> "$QUEUE/$item/err"
    echo $? > "$QUEUE/$item/status.new"
    mv "$QUEUE/$item/status.new" "$QUEUE/$item/status"
  done
}

# Print item $1's output and count its result.
collect() {
  { IFS= read -r name; IFS= read -r file; } < "$QUEUE/$1/meta"
  verdict=lost
  if [ -f "$QUEUE/$1/status" ]; then
    cat "$QUEUE/$1/out"
    cat "$QUEUE/$1/err" >&2
    read -r verdict < "$QUEUE/$1/status"
  else
    printf '\033[0;31mcheck-defects: %s: DID NOT RUN: there is no result (its worker was lost, or never reached it)\033[0m\n' \
      "$name" >&2
  fi
  if [ -z "$file" ]; then
    [ "$verdict" = 0 ] || fail=1
  elif [ "$verdict" = 0 ]; then
    caught=$((caught + 1))
  else
    failed_plants=$((failed_plants + 1)); fail=1
  fi
}

run_queued() {
  [ "$queued" -gt 0 ] || return 0
  # The control's programs would come along in every copy. One whose path did
  # not match make's rule exactly would be taken as already built and the OLD
  # program run against nothing patched: a green run that planted nothing. So
  # they are removed, and a path that cannot be built is an error.
  rm -rf "$SCRATCH/control/$BUILD_DIR"/apps/test* "$SCRATCH/control/$BUILD_DIR"/apps/*.a \
    "$SCRATCH/control/$BUILD_DIR"/apps/*.so* "$SCRATCH/control/$BUILD_DIR"/apps/fuzz
  printf 'check-defects: %s plants on %s workers, make -j%s each\n' \
    "$((total - skipped))" "$WORKERS" "$JOBS"
  # An interrupted gate lets each worker finish the plant it is on.
  trap 'touch "$QUEUE/stop"; wait; exit 130' INT TERM HUP
  pids=''
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    ( ( worker ); echo $? > "$QUEUE/exit.$w" ) &
    pids="$pids $w:$!"
  done
  next=1
  while [ "$next" -le "$queued" ]; do
    if [ -f "$QUEUE/$next/status" ]; then
      collect "$next"
      next=$((next + 1))
      continue
    fi
    alive=0
    for p in $pids; do
      [ -f "$QUEUE/exit.${p%:*}" ] && continue
      kill -0 "${p#*:}" 2>/dev/null && alive=1
    done
    [ $alive -eq 1 ] || break
    sleep 1
  done
  wait
  # No worker is left: what has no result now did not run.
  while [ "$next" -le "$queued" ]; do
    collect "$next"
    next=$((next + 1))
  done
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    status=none
    [ -f "$QUEUE/exit.$w" ] && read -r status < "$QUEUE/exit.$w"
    if [ "$status" != 0 ]; then
      printf '\033[0;31mcheck-defects: worker %s was lost (exit status %s)\033[0m\n' "$w" "$status" >&2
      fail=1
    fi
  done
  trap - INT TERM HUP
}

# ---- The settings --------------------------------------------------------------

# A bound of zero taken as no bound.
plant settings-zero src/settings.c testSettings \
  'Settings.ZeroTurnsNoBoundOff @ settings-zero' \
    '      settings->fetch_ms == 0 || settings->url_ms == 0) {' \
    '      settings->fetch_ms == 0) {'

# A CRL cap nothing could ever reach.
plant settings-crl-past-flight src/settings.c testSettings \
  'Settings.ABoundThatCouldNotBeReachedIsRefused @ settings-crl-past-flight' \
    '  if (settings->max_crl_bytes > settings->max_bytes_in_flight) {' \
    '  if (settings->max_crl_bytes > settings->max_bytes_in_flight + 1) {'

# A URL clock longer than the one it runs inside.
plant settings-url-past-fetch src/settings.c testSettings \
  'Settings.ABoundThatCouldNotBeReachedIsRefused @ settings-url-past-fetch' \
    '  if (settings->url_ms > settings->fetch_ms) {' \
    '  if (settings->url_ms > settings->fetch_ms + 1) {'

# A response head without its most.
plant settings-head-range src/settings.c testSettings \
  'Settings.TheResponseHeadHasALeastAndAMost @ settings-head-range' \
    '< GCFETCH_RESPONSE_HEAD_MIN ||
      settings->max_response_head_bytes > GCFETCH_RESPONSE_HEAD_MAX) {' \
    '< GCFETCH_RESPONSE_HEAD_MIN) {'

# ---- The URL reader ------------------------------------------------------------

# The URL reader judges every octet before it reads a field.
# A control character is refused by the octet check, and again by the host
# check and the path check; the plant removes all three, because removing one
# changes nothing anyone can see.
plant url-control-accepted src/fetch/url.c testFetch_url \
  'FetchUrl.ControlCharactersNeverReachTheRequest @ url-control-accepted' \
    '    if (c < 0x21 || c > 0x7E ||' \
    '    if (c > 0x7E ||' \
    '  return is_unreserved(c) || is_sub_delim(c);' \
    '  (void)c;
  return 1;' \
    '  if (!path_and_query_are_valid(url + auth_end, len - auth_end)) {' \
    '  if (0) {'

# The scheme compared by its first letter only.
plant url-scheme-open src/fetch/url.c testFetch_url \
  'FetchUrl.TheSchemeIsHttpInAnyCase @ url-scheme-open' \
    '    if (c != scheme[i]) {' \
    '    if (i > 0 && c != scheme[i]) {'

# Every octet of "http://" compared, not the first letter only.
plant url-scheme-letter src/fetch/url.c testFetch_url \
  'FetchUrl.EveryOctetOfTheSchemeIsCompared @ url-scheme-letter' \
    '  for (size_t i = 0; i < sizeof scheme - 1; i++) {
    char c = url[i];' \
    '  for (size_t i = 0; i < sizeof scheme - 3; i++) {
    char c = url[i];'

# The whole URL bounded at the spec's 2,048 octets.
plant url-length-bound src/fetch/fetch_internal.h testFetch_url \
  'FetchUrl.TheWholeUrlIsBounded @ url-length-bound' \
    '#define GCFETCH_URL_MAX 2048u' \
    '#define GCFETCH_URL_MAX 2049u'

# A percent-encoded octet in a host let through.
plant url-host-pct src/fetch/url.c testFetch_url \
  'FetchUrl.AHostIsNeverPercentEncoded @ url-host-pct' \
    '  return is_unreserved(c) || is_sub_delim(c);' \
    "  return is_unreserved(c) || is_sub_delim(c) || c == '%';"

# 127.1, 2130706433 and 0x7f.1 let through as names.
plant url-numeric-host src/fetch/url.c testFetch_url \
  'FetchUrl.ANumericHostIsADottedQuadOrNothing @ url-numeric-host' \
    '  if (last_label_is_number(s, n)) {' \
    '  if (0) {'

# An IPv6 literal judged by its length, not by its grammar.
plant url-ipv6-grammar src/fetch/url.c testFetch_url \
  'FetchUrl.AnIpv6AddressIsReadByTheGrammarNotByTheCharacters @ url-ipv6-grammar' \
    '    if (!gcfetch_parse_ipv6(r.host, host_len, v6)) {' \
    '    if ((void)v6, host_len < 2) {'

# A path and a query carried as written, whatever they hold.
plant url-path-syntax src/fetch/url.c testFetch_url \
  'FetchUrl.ThePathAndQueryAreRfc3986 @ url-path-syntax' \
    '  if (!path_and_query_are_valid(url + auth_end, len - auth_end)) {' \
    '  if (0) {'

plant url-path-pct src/fetch/url.c testFetch_url \
  'FetchUrl.ThePathAndQueryAreRfc3986 @ url-path-syntax' \
    '      if (n - i < 3 || !is_hex(s[i + 1]) || !is_hex(s[i + 2])) {' \
    '      if (0) {'

# The fetch harness: what it asserts is seen to fail.
plant fuzz-fetch-port-zero src/fetch/url.c fuzz-replay \
  'port zero read' \
    '  r.port = 80;' \
    '  r.port = 0;'

plant fetch-tls-offered src/fetch/url.c testFetch_core \
  'FetchCore.NoTlsIsOffered @ fetch-tls-offered' \
    '  for (size_t i = 0; i < sizeof scheme - 1; i++) {
    char c = url[i];' \
    '  const int tls = len > 8 && (url[4] == 115 || url[4] == 83);
  for (size_t i = 0; i < sizeof scheme - 1; i++) {
    char c = url[i + (i >= 4 && tls ? 1 : 0)];' \
    '  size_t pos = sizeof scheme - 1;' \
    '  size_t pos = sizeof scheme - 1 + (tls ? 1 : 0);'

# S7b: a URL a real certificate carries, refused by the reader.
plant url-corpus-refused src/fetch/url.c testFetch_url_corpus \
  'FetchUrlCorpus.EveryHttpUrlACertificateCarriesIsRead @ url-corpus-refused' \
    "strchr(\"!\$&'()*+,;=\", c)" \
    "strchr(\"!\$&'*+,;=\", c)"

# ---- The request ---------------------------------------------------------------

# The Host field without the port the URL gave, when it is 80.
plant fetch-host-port-dropped src/fetch/request.c testFetch_request \
  'FetchRequest.TheAuthorityIsTheDialedHost @ fetch-host-port-dropped' \
    '  out->authority_len = u->authority_len;' \
    '  out->authority_len = u->authority_len;
  if (u->authority_len > 3 && memcmp(u->authority + u->authority_len - 3, ":80", 3) == 0) {
    out->authority_len -= 3;
    out->authority[out->authority_len] = 0;
  }'

# An OCSP request that fits a GET sent as a POST (RFC 5019 section 5).
plant fetch-post-short src/fetch/request.c testFetch_request \
  'FetchRequest.AShortOcspRequestIsAGet @ fetch-post-short' \
    '        sent_len(&g) <= GCFETCH_GET_URL_MAX) {' \
    '        sent_len(&g) <= 0) {'

# One that does not fit sent as a GET.
plant fetch-get-long src/fetch/request.c testFetch_request \
  'FetchRequest.ALongOcspRequestIsAPostOfTheRequestAsItWas @ fetch-get-long' \
    '        sent_len(&g) <= GCFETCH_GET_URL_MAX) {' \
    '        sent_len(&g) <= GCFETCH_URL_MAX) {'

# A URL with no path asked for without counting the "/" that is added to it.
plant fetch-get-slash-uncounted src/fetch/request.c testFetch_request \
  'FetchRequest.AUrlWithNoPathCountsTheSlashItsRequestAdds @ fetch-get-slash' \
  '      (slash ? 1u : 0u);' \
  '      (slash ? 0u : 0u);'

# base64url, where the standard alphabet is the one a responder reads.
plant fetch-base64url src/fetch/request.c testFetch_request \
  'FetchRequest.TheEncodingIsStandardBase64WithThreeCharactersEscaped @ fetch-base64url' \
    '    GCFETCH_Url g;
' \
    '    GCFETCH_Url g;
    for (size_t i = 0; cr == GCERT_OK && i + 2 < n; i++) {
      if (get[i] == '"'%'"' && get[i + 1] == '"'2'"' && get[i + 2] == '"'B'"') {
        get[i] = '"'-'"';
        memmove(get + i + 1, get + i + 3, n - i - 3);
        n -= 2;
      }
    }
'

plant fuzz-fetch-get-boundary-low src/fetch/request.c fuzz-replay \
  'a request that is a GET past 255 octets or a POST within them' \
    '        sent_len(&g) <= GCFETCH_GET_URL_MAX) {' \
    '        sent_len(&g) < GCFETCH_GET_URL_MAX) {'

plant fuzz-fetch-get-boundary-high src/fetch/request.c fuzz-replay \
  'a request that is a GET past 255 octets or a POST within them' \
    '        sent_len(&g) <= GCFETCH_GET_URL_MAX) {' \
    '        sent_len(&g) <= GCFETCH_GET_URL_MAX + 1) {'

# ---- The exchange --------------------------------------------------------------

# A body that ends short of its length reported as the whole answer.
plant fetch-short-body-complete src/fetch/exchange.c testExchange \
  'Exchange.ATruncatedBodyIsNeverAShortAnswer @ fetch-short-body-complete' \
    '  // Closed before a whole response: never a complete one.
  cut(x, ev);' \
    '  // Closed before a whole response: never a complete one.
  end(x, ev);'

# The content bound not given to the parser.
plant fetch-body-past-bound src/fetch/exchange.c testExchange \
  'Exchange.TheContentIsBounded @ fetch-body-past-bound' \
    '  cl.max_body_bytes = max_body_bytes;' \
    '  cl.max_body_bytes = UINT64_MAX;' \
    '  cl.max_chunk_size = max_body_bytes;' \
    '  cl.max_chunk_size = UINT64_MAX;
  (void)max_body_bytes;'

# The head bound not given to the parser.
plant fetch-head-unbounded src/fetch/exchange.c testExchange \
  'Exchange.TheHeadIsBounded @ fetch-head-unbounded' \
    '  cl.max_head_bytes = max_head_bytes;
  if (cl.max_line_length > cl.max_head_bytes) {
    cl.max_line_length = cl.max_head_bytes;
  }' \
    '  (void)max_head_bytes;
  cl.max_head_bytes = 1u << 24;
  cl.max_line_length = 1u << 24;'

# What follows the end of a response read as more of it, as a connection kept
# for another request would. (There is no plant for a second request: an
# exchange is made with its only one, so there is no call that asks again.)
plant fetch-read-past-end src/fetch/exchange.c testExchange \
  'Exchange.BytesAfterTheEndAreNotRead @ fetch-read-past-end' \
    '      end(x, ev);
      break;' \
    '      ev->type = GCFETCH_EXCHANGE_END;
      (void)ghttp_parser_expect_response_to(x->parser, "GET");
      *out_consumed = used;
      return GCFETCH_OK;'

plant fuzz-fetch-body-past-bound src/fetch/exchange.c fuzz-replay \
  'content past its bound' \
    '  cl.max_body_bytes = max_body_bytes;' \
    '  cl.max_body_bytes = UINT64_MAX;' \
    '  cl.max_chunk_size = max_body_bytes;' \
    '  cl.max_chunk_size = UINT64_MAX;
  (void)max_body_bytes;'

plant fuzz-fetch-short-body src/fetch/exchange.c fuzz-replay \
  'an end before the declared length' \
    '  // Closed before a whole response: never a complete one.
  cut(x, ev);' \
    '  // Closed before a whole response: never a complete one.
  end(x, ev);'

# ---- The core ------------------------------------------------------------------

# The fetcher's core (src/fetch/fetch.c).
plant fetch-sharing-never src/fetch/fetch.c testFetch_core \
  'FetchCore.OneFetchServesEveryWaiter @ fetch-sharing-never' \
    '    if (!f->nonce && !f->done && f->kind == kind && f->bound == bound &&' \
    '    if (0 && !f->nonce && !f->done && f->kind == kind && f->bound == bound &&'

plant fetch-nonce-shared src/fetch/fetch.c testFetch_core \
  'FetchCore.AWantWithANonceIsNeverShared @ fetch-nonce-shared' \
    '    if (!f->nonce && !f->done && f->kind == kind && f->bound == bound &&' \
    '    if (!f->done && f->kind == kind && f->bound == bound &&' \
    '  if (t->nonce_len != 0) {
    return NULL;' \
    '  if (0) {
    return NULL;'

plant fetch-cap-unenforced src/fetch/fetch.c testFetch_core \
  'FetchCore.TheCapAndTheQueue @ fetch-cap-unenforced' \
    '  if (c->nfetch >= c->cfg.settings.max_fetches_per_loop || pressed ||' \
    '  if (pressed ||'

plant fetch-no-cancel-at-zero src/fetch/fetch.c testFetch_core \
  'FetchCore.TheLastWaiterGoingTakesTheFetchWithIt @ fetch-no-cancel-at-zero' \
    '  if (f->waiter_count == 0 && !f->delivering) {' \
    '  if (0) {'

plant fetch-urls-uncapped src/fetch/fetch.c testFetch_core \
  'FetchCore.EveryUrlButTheEighthIsNeverTried @ fetch-urls-uncapped' \
    '         w->tried < GCFETCH_URLS_MAX) {' \
    '         1) {'

plant fetch-bytes-uncounted src/fetch/fetch.c testFetch_core \
  'FetchCore.TheBytesInFlightAreChargedAndBounded @ fetch-bytes-uncounted' \
    '      c->cfg.ports.charge(c->cfg.ports.ctx, add) != 0) {' \
    '      0) {'

plant fetch-bounds-unapplied src/fetch/fetch.c testFetch_core \
  'FetchCore.TheUrlClockAndTheSuspensionClock @ fetch-bounds-unapplied' \
    '    if (w == NULL || w->uclock > now_ms) {' \
    '    if (w == NULL || 1) {'

plant fetch-queue-outlives src/fetch/fetch.c testFetch_core \
  'FetchCore.AQueuedWantExpiresWithItsSuspension @ fetch-queue-outlives' \
    '    if (late == NULL || late->deadline > now_ms) {' \
    '    if (late == NULL || 1) {'

plant fetch-resume-want-open src/fetch/fetch.c testFetch_core \
  'FetchCore.TheHandshakeResumesOnlyWhenEveryWantIsClosed @ fetch-resume-want-open' \
    '  for (size_t i = 0; i < s->count; i++) {
    if (s->wants[i].state != W_CLOSED) {' \
    '  for (size_t i = 0; i < 1 && i < s->count; i++) {
    if (s->wants[i].state != W_CLOSED) {'

plant fetch-oom-left-open src/fetch/fetch.c testFetch_core \
  'FetchCore.AnAllocationThatFailsLeavesNoWantOpen @ fetch-oom-left-open' \
    '      if (wants[i].state == GTLS_FETCH_NONE) {
        c->st.asked++;
        host->unavailable(host->ctx, i);
        c->st.unavailable++;
      }' \
    '      (void)i;'

plant fetch-answer-judged src/fetch/fetch.c testFetch_core \
  'FetchCore.AFetchIsDialedWrittenReadAndHandedBack @ fetch-answer-judged' \
    '    if (f->status_ok && f->len > 0) {' \
    '    if (f->status_ok && f->len > 3 && f->buf[0] == 0x30) {'

plant fetch-status-unjudged src/fetch/fetch.c testFetch_core \
  'FetchCore.OnlyA200IsAnAnswer @ fetch-status-unjudged' \
    '    if (st != 200 || !head_codings_are_plain(ev->headers)) {' \
    '    if (!head_codings_are_plain(ev->headers)) {'

plant fetch-nonfetchable src/fetch/fetch.c testFetch_core \
  'FetchCore.ANotFetchableUrlIsNeverDialed @ fetch-nonfetchable' \
    '    if (!u->fetchable || gcfetch_url_parse(u->url, u->len, &parsed) != GCFETCH_OK) {' \
    '    if (gcfetch_url_parse(u->url, u->len, &parsed) != GCFETCH_OK) {'

# Where a fetch may go: the allow callback and the address policy.
plant fetch-allow-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.TheAllowCallbackIsGivenTheParsedHostAndPort @ fetch-allow-ignored' \
    '    if (s->host.allow != NULL &&' \
    '    if (0 && s->host.allow != NULL &&'

plant fetch-allow-url-text src/fetch/fetch.c testFetch_core \
  'FetchCore.TheAllowCallbackIsGivenTheParsedHostAndPort @ fetch-allow-url-text' \
    '        !s->host.allow(s->host.ctx, parsed.host, parsed.host_len, parsed.port)) {' \
    '        !s->host.allow(s->host.ctx, u->url, u->len, parsed.port)) {'

plant fetch-literal-unchecked src/fetch/fetch.c testFetch_core \
  'FetchCore.AnAddressLiteralTheDefaultPolicyRefusesIsNeverDialed @ fetch-literal-unchecked' \
    '    if (gcfetch_url_address(&parsed, &literal) &&' \
    '    if (0 && gcfetch_url_address(&parsed, &literal) &&'

plant fetch-policy-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.ThePolicyTheCoreWasMadeWithIsTheOneApplied @ fetch-policy-ignored' \
    '!gnio_address_allowed(&c->cfg.address_rule, &literal)' \
    '!gnio_address_allowed(NULL, &literal)'

# Time, cancel, and the order things happen in.
plant fetch-cancel-clock-zero src/fetch/fetch.c testFetch_core \
  'FetchCore.ACancelAdmitsWhatWaitedOnTheCallersClock @ fetch-cancel-clock-zero' \
    '  now_ms = mono(c, now_ms);
  GCFETCH_Susp * s = *slot;' \
    '  now_ms = 0;
  GCFETCH_Susp * s = *slot;'

plant fetch-clock-backward src/fetch/fetch.c testFetch_core \
  'FetchCore.TimeNeverRunsBackward @ fetch-clock-backward' \
    '  if (now < c->clock) {' \
    '  if (0) {'

plant fetch-cancel-admits-own src/fetch/fetch.c testFetch_core \
  'FetchCore.ACancelNeverAdmitsOrAnswersTheSuspensionItEnds @ fetch-cancel-admits-own' \
    '    if (f != NULL && fetch_drop_if_unwanted(f)) {' \
    '    if (f != NULL && (fetch_release_if_unwanted(f, now_ms), 0)) {'

plant fetch-waiter-freed src/fetch/fetch.c testFetch_core \
  'FetchCore.ADeliveryWhoseWaitersAreAllCanceledIsNotFreedUnderIt @ fetch-waiter-freed' \
    '  if (f->waiter_count == 0 && !f->delivering) {
    fetch_unlink(f);' \
    '  if (f->waiter_count == 0) {
    fetch_unlink(f);'

plant fetch-open-failed src/fetch/fetch.c testFetch_core \
  'FetchCore.AFailureReportedInsideOpenIsNotAUseAfterFree @ fetch-open-failed' \
    '    f->pend_failed = 1;' \
    '    f->pend_failed = 0;'

plant fetch-open-connected src/fetch/fetch.c testFetch_core \
  'FetchCore.AConnectReportedInsideOpenSendsTheRequestWhenOpenReturns @ fetch-open-connected' \
    '    f->pend_connected = 1;' \
    '    f->pend_connected = 0;'

plant fetch-open-bytes src/fetch/fetch.c testFetch_core \
  'FetchCore.BytesReportedInsideOpenFailTheUrl @ fetch-open-bytes' \
    '  if (r != GCFETCH_OK || f->pend_failed || f->pend_bad ||' \
    '  if (r != GCFETCH_OK || f->pend_failed ||'

plant fetch-conn-id-reused src/fetch/fetch.c testFetch_core \
  'FetchCore.AnEventForAConnectionThatIsGoneIsIgnored @ fetch-conn-id-reused' \
    '  f->id = ++c->next_id;' \
    '  f->id = 1; (void)c->next_id;'

plant fetch-url-clock-shared src/fetch/fetch.c testFetch_core \
  'FetchCore.AWantThatJoinsHasItsOwnUrlClock @ fetch-url-clock-shared' \
    '  w->uclock = now + c->cfg.settings.url_ms;' \
    '  w->uclock = w->f->waiter_count > 1 ? w->f->waiters->wnext->uclock : now + c->cfg.settings.url_ms;'

plant fetch-pressed-no-retry src/fetch/fetch.c testFetch_core \
  'FetchCore.APressedBudgetIsRetriedOnTheClock @ fetch-pressed-no-retry' \
    '  if (c->retry && c->nqueue > 0 && c->retry_at < d) {' \
    '  if (0 && c->retry && c->nqueue > 0 && c->retry_at < d) {'

plant fetch-susp-share-unbounded src/fetch/fetch.c testFetch_core \
  'FetchCore.OneSuspensionCannotTakeEveryDial @ fetch-susp-share-unbounded' \
    '  if (w->s->active >= GCFETCH_PER_SUSPENSION_MAX) {' \
    '  if (0 && w->s->active >= GCFETCH_PER_SUSPENSION_MAX) {'

# What a response may be.
plant fetch-interim-once src/fetch/fetch.c testFetch_core \
  'FetchCore.InterimResponsesAreSkippedUpToABound @ fetch-interim-once' \
    '      if (f->interim < GCFETCH_INTERIM_MAX) {' \
    '      if (st == 100 && f->interim < 1) {'

plant fetch-interim-unbounded src/fetch/fetch.c testFetch_core \
  'FetchCore.InterimResponsesAreSkippedUpToABound @ fetch-interim-unbounded' \
    '      if (f->interim < GCFETCH_INTERIM_MAX) {' \
    '      if (1) {'

plant fetch-coding-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.ACodedResponseIsNotAnAnswer @ fetch-coding-ignored' \
    '    if (st != 200 || !head_codings_are_plain(ev->headers)) {' \
    '    if (st != 200) {'

plant fetch-chunked-cut src/fetch/fetch.c testFetch_core \
  'FetchCore.WhatAConnectionEndedBodyTells @ fetch-chunked-cut' \
    '  case GCFETCH_EXCHANGE_CUT:
    fetch_fail(f, now);
    return 1;' \
    '  case GCFETCH_EXCHANGE_CUT:
    return 1;'

# The library's own limits, the ports that can refuse, and what is fetched.
plant fetch-bytes-limit-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.TheLibraryLimitOnBytesInFlightIsCrossed @ fetch-bytes-limit-ignored' \
    '  if (c->bytes + add > c->cfg.settings.max_bytes_in_flight ||
      c->cfg.ports.charge(c->cfg.ports.ctx, add) != 0) {' \
    '  if (c->cfg.ports.charge(c->cfg.ports.ctx, add) != 0) {'

plant fetch-bytes-admit-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.AWantIsNotAdmittedWhileTheLimitOnBytesIsReached @ fetch-bytes-admit-ignored' \
    '      c->bytes >= c->cfg.settings.max_bytes_in_flight) {' \
    '      0) {'

plant fetch-length-bound-off-by-one src/fetch/fetch.c testFetch_core \
  'FetchCore.AContentLengthAtTheBoundIsAnAnswerAndOnePastIsNot @ fetch-length-bound-off-by-one' \
    'ev->content_length > f->bound' \
    'ev->content_length >= f->bound'

plant fetch-write-failure-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.AWriteThatFailsFailsTheUrlAtOnce @ fetch-write-failure-ignored' \
    '  return c->cfg.ports.write(c->cfg.ports.ctx, f->handle, out, n) != GCFETCH_OK;' \
    '  (void)c->cfg.ports.write(c->cfg.ports.ctx, f->handle, out, n);
  return 0;'

plant fetch-answer-oom-final src/fetch/fetch.c testFetch_core \
  'FetchCore.AnAnswerRefusedForMemoryGoesOnToTheNextUrl @ fetch-answer-oom-final' \
    '      } else if (r == GCFETCH_ERR_OOM) {' \
    '      } else if (0) {'

plant fetch-ocsp-depth-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.AnOcspUrlOfAWantAboveTheLeafIsNotFetched @ fetch-ocsp-depth-ignored' \
    '      if (t->request == NULL || t->request_len == 0 || t->depth != 0) {' \
    '      if (t->request == NULL || t->request_len == 0) {'

plant fetch-delta-skipped src/fetch/fetch.c testFetch_core \
  'FetchCore.ADeltaCrlUrlIsFetchedAsACrl @ fetch-delta-skipped' \
    '    } else if (u->kind == GCERT_URL_CRL || u->kind == GCERT_URL_DELTA_CRL) {' \
    '    } else if (u->kind == GCERT_URL_CRL) {'

plant fetch-crl-cap-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.TheLibraryCapOnACrlBoundsTheWantsOwn @ fetch-crl-cap-ignored' \
    '  if (b > w->s->core->cfg.settings.max_crl_bytes) {' \
    '  if (0) {'

plant fetch-bound-unkeyed src/fetch/fetch.c testFetch_core \
  'FetchCore.TheBoundIsPartOfWhatIsShared @ fetch-bound-unkeyed' \
    '    if (!f->nonce && !f->done && f->kind == kind && f->bound == bound &&' \
    '    if (!f->nonce && !f->done && f->kind == kind && (f->bound == bound || 1) &&'

plant fetch-queue-lifo src/fetch/fetch.c testFetch_core \
  'FetchCore.TheQueueIsServedInTheOrderItWasJoined @ fetch-queue-lifo' \
    '    for (Want * w = c->qhead; w != NULL; w = w->qnext) {' \
    '    for (Want * w = c->qtail; w != NULL; w = w->qprev) {'

plant fetch-queue-jumped src/fetch/fetch.c testFetch_core \
  'FetchCore.ANewWantNeverJumpsAQueueThatWaits @ fetch-queue-jumped' \
    '    enqueue(w);
    drain_queue(c, now);
    return;' \
    '    {
      const Admit direct = admit(w, now);
      if (direct == ADMIT_ATTACHED) {
        return;
      }
    }
    enqueue(w);
    drain_queue(c, now);
    return;'

plant fetch-redirect-followed src/fetch/fetch.c testFetch_core \
  'FetchCore.Cve2026_118766_AndCve2026_70667_ARedirectIsNeverFollowed @ fetch-redirect-followed' \
    '    if (st != 200 || !head_codings_are_plain(ev->headers)) {' \
    '    if (st >= 300 && st < 400) {
      void * other = NULL;
      GCFETCH_ConnId none = {0};
      (void)f->core->cfg.ports.open(f->core->cfg.ports.ctx, "third.test", 10, 0, 80, none, &other);
    }
    if (st != 200 || !head_codings_are_plain(ev->headers)) {'

plant fuzz-core-resume-open src/fetch/fetch.c fuzz-replay \
  'a handshake resumed with a want open' \
    '    if (s->wants[i].state != W_CLOSED) {
      return;' \
    '    if (0) {
      return;'

plant fuzz-core-bytes src/fetch/fetch.c fuzz-replay \
  'what the core holds is not what the budget was charged' \
    '    c->bytes -= f->cap;
    c->cfg.ports.release' \
    '    c->cfg.ports.release'

plant fuzz-core-cap src/fetch/fetch.c fuzz-replay \
  'more fetches running than the cap' \
    '  if (c->nfetch >= c->cfg.settings.max_fetches_per_loop || pressed ||' \
    '  if (c->nfetch > c->cfg.settings.max_fetches_per_loop || pressed ||'

plant fuzz-core-due-left src/fetch/fetch.c fuzz-replay \
  'something left due at the time of a tick' \
    '    if (w == NULL || w->uclock > now_ms) {' \
    '    if (w == NULL || 1) {'

# Roles the fetcher does not play: no proxy from the environment, no TLS.
plant fetch-proxy-env src/fetch/fetch.c testFetch_core \
  'FetchCore.TheEnvironmentIsNeverConsulted @ fetch-proxy-env' \
    '#include <string.h>' \
    '#include <stdlib.h>
#include <string.h>' \
    '  r = c->cfg.ports.open(c->cfg.ports.ctx, parsed.host, parsed.host_len,' \
    '  r = c->cfg.ports.open(c->cfg.ports.ctx,
          getenv("http_proxy") ? "proxy.test" : parsed.host,
          getenv("http_proxy") ? 10 : parsed.host_len,'

plant reload-fetch-limits-kept src/fetch/fetch.c testFetch_core \
  'FetchCore.ALowerFetchCapGivenLaterHoldsWhatIsBegunNext @ reload-fetch-cap' \
    '  c->cfg.settings = *settings;
' \
    '  c->cfg.settings.fetch_ms = settings->fetch_ms;
  c->cfg.settings.url_ms = settings->url_ms;
'

# A shorter URL clock waits behind a longer one given earlier.
plant reload-fetch-url-order src/fetch/fetch.c testFetch_core \
  'FetchCore.ShorterClocksGivenLaterFireFirst @ reload-fetch-order' \
    '  while (before != NULL && before->uclock > w->uclock) {' \
    '  while (0 && before->uclock > w->uclock) {'

plant reload-fetch-suspension-order src/fetch/fetch.c testFetch_core \
  'FetchCore.ShorterClocksGivenLaterFireFirst @ reload-fetch-suspension-order' \
    '  while (before != NULL && before->deadline > s->deadline) {' \
    '  while (0 && before->deadline > s->deadline) {'

# The revocation questions: each one asked, and its one end.
plant fetch-asked-lost src/fetch/fetch.c testFetch_core \
  'FetchCore.OneFetchServesEveryWaiter @ fetch-asked' \
    '    c->st.asked += ws[i].state == W_IDLE;' ''

plant fetch-abandoned-lost src/fetch/fetch.c testFetch_core \
  'FetchCore.TheLastWaiterGoingTakesTheFetchWithIt @ fetch-abandoned' \
    '    c->st.abandoned += w->state != W_CLOSED;' ''

plant fetch-abandoned-closed src/fetch/fetch.c testFetch_core \
  'FetchCore @ fetch-wants-balance' \
    '    c->st.abandoned += w->state != W_CLOSED;' '    c->st.abandoned++;'

plant fetch-asked-without-memory src/fetch/fetch.c testFetch_core \
  'FetchCore @ fetch-wants-balance' \
    '        c->st.asked++;' ''

plant fetch-late-lost src/fetch/fetch.c testFetch_core \
  'FetchCore.TheUrlClockAndTheSuspensionClock @ fetch-late' \
    '    c->st.late++;' ''

plant fetch-urls-late-lost src/fetch/fetch.c testFetch_core \
  'FetchCore.TheUrlClockAndTheSuspensionClock @ fetch-urls-late' \
    '    c->st.urls_late++;' ''

# The agent the core was made with not the one that is sent.
plant fetch-agent-fixed src/fetch/fetch.c testFetch_core \
  'FetchCore.AFetchIsDialedWrittenReadAndHandedBack @ fetch-agent-fixed' \
    '          c->cfg.user_agent, a, &rq, &storage)' \
    '          "another", a, &rq, &storage)'

# ---- The fetcher: what joins the core to `net`, and to a handshake ----------------

plant fetch-skip-ldap src/fetch/fetch.c testFetcher \
  'Fetcher.AUrlThatIsNotHttpIsPassedOver @ fetch-skip-ldap' \
    '    if (!u->fetchable || gcfetch_url_parse(u->url, u->len, &parsed) != GCFETCH_OK) {
      continue;
    }' \
    '    if (!u->fetchable || gcfetch_url_parse(u->url, u->len, &parsed) != GCFETCH_OK) {
      break;
    }'

plant fetch-allow-wired src/fetcher.c testFetcher \
  'Fetcher.TheAllowCallbackIsAskedBeforeANameIsLookedUp @ fetch-allow-wired' \
    '  host.allow = fetcher->allow != NULL ? host_allow : NULL;' \
    '  host.allow = NULL;'

plant fetch-bounds-wired src/fetcher.c testFetcher \
  'Fetcher.AResponderThatNeverAnswersIsGivenUpAtTheClocks @ fetch-bounds-wired' \
    '  fc.settings = fetcher->settings;' \
    '  gcfetch_settings_default(&fc.settings);'

plant fetch-sharing-wired src/fetcher.c testFetcher \
  'Fetcher.TwoHandshakesAtOnceShareOneFetch @ fetch-sharing-wired' \
    '  LoopFetch * lf = lf_find(fetcher, loop);
  if (lf == NULL) {
    lf = lf_make(fetcher, loop);
  } else {
    lf_refresh(lf);
  }' \
    '  LoopFetch * lf = lf_make(fetcher, loop);'

# Only a listener's connection has a server's handle to its loop.
plant fetch-for-servers-only src/fetcher.c testFetcher \
  'Fetcher.AClientFetchesTheListAServersCertificateNames @ fetch-for-a-client' \
    '  GCU_Loop * loop = gnio_conn_loop(conn);
  if (loop == NULL) {' \
    '  const GNIO_ConnInfo * info = gnio_conn_info(conn);
  GCU_Loop * loop = info == NULL ? NULL : gnio_loop_cutil(info->loop);
  if (loop == NULL) {' \
    '#include <ghoti.io/net/resolve.h>' \
    '#include <ghoti.io/net/resolve.h>
#include <ghoti.io/net/server.h>'

plant fetcher-agent-ignored src/fetcher.c testFetcher \
  'Fetcher.ARequestIsPlainHttpWithTheAgentItWasGiven @ fetcher-agent-given' \
    '  fc.user_agent = fetcher->user_agent;' \
    '  fc.user_agent = GCFETCH_DEFAULT_USER_AGENT;'

plant fetcher-names-unjudged src/fetcher.c testFetcher \
  'Fetcher.ANameThatLeadsToARefusedAddressIsNotConnectedTo @ fetcher-names-judged' \
    '    GNIO_Resolver judged;
' \
    '    GNIO_Resolver judged;
    const GNIO_AddressRule any = {.allow = GNIO_ADDRESS_LOOPBACK};
' \
    '        &fetcher->address_rule, &judged);' \
    '        &any, &judged);'

plant fetcher-literals-unjudged src/fetcher.c testFetcher \
  'Fetcher.ARefusedAddressInAUrlIsNotConnectedTo @ fetcher-literals-judged' \
    '  fc.address_rule = fetcher->address_rule;' \
    '  fc.address_rule.allow = GNIO_ADDRESS_LOOPBACK;'

# A waiting handshake is found on the loop its connection runs on, not on the
# one the thread last began a fetch for.
plant fetch-cancel-own-loop src/fetcher.c testFetcher \
  'Fetcher.AConnectionThatEndsIsFoundOnItsOwnLoop @ fetch-cancel-own-loop' \
    'static void fetcher_start(' \
    'static GCU_Loop * last_loop;
static void fetcher_start(' \
    '  GCU_Loop * loop = gnio_conn_loop(conn);
  if (loop == NULL) {' \
    '  GCU_Loop * loop = gnio_conn_loop(conn);
  last_loop = loop;
  if (loop == NULL) {' \
    '  GCU_Loop * loop = gnio_conn_loop(conn);
  LoopFetch * lf = loop == NULL ? NULL : lf_find(fetcher, loop);' \
    '  GCU_Loop * loop = last_loop;
  LoopFetch * lf = loop == NULL ? NULL : lf_find(fetcher, loop);'

plant fetch-pressed-held src/fetcher.c testFetcher \
  'Fetcher.APressedBudgetHoldsAFetchUntilThereIsRoom @ fetch-pressed-held' \
    '  return gnio_budget_pressed(lf->owner->budget) ? 1 : 0;' \
    '  return gnio_budget_pressed(lf->owner->budget) ? 0 : 0;'

plant fetch-timer-rearmed src/fetcher.c testFetcher \
  'Fetcher.APressedBudgetHoldsAFetchUntilThereIsRoom @ fetch-timer-rearmed' \
    '  if (lf->timer_at > next && !lf->timer_cancel_asked) {' \
    '  if (0 && lf->timer_at > next && !lf->timer_cancel_asked) {'

plant fetch-bytes-bound src/fetcher.c testFetcher \
  'Fetcher.TheBoundOnAnswerBytesHoldsAcrossLoops @ fetch-bytes-bound' \
    '  if (before > cap || bytes > cap - before) {' \
    '  if (before > cap) {'

plant fetch-cancel-reaches-core src/fetcher.c testFetcher \
  'Fetcher.AConnectionThatEndsMidDialTakesTheDialWithIt @ fetch-cancel-reaches-core' \
    '  gcfetch_core_cancel(lf->core, now_ms(), &s->slot);
  gcu_allocator_free(fetcher->budget_alloc, s);' \
    '  (void)now_ms();'

plant fetch-close-cancels-dial src/fetcher.c testFetcher \
  'Fetcher.AConnectionThatEndsMidDialTakesTheDialWithIt @ fetch-close-cancels-dial' \
    '  if (d->dial != NULL) {
    GNIO_Dial * dial = d->dial;' \
    '  if (0 && d->dial != NULL) {
    GNIO_Dial * dial = d->dial;'

plant fetch-cancel-closes-connection src/fetcher.c testFetcher \
  'Fetcher.AConnectionThatEndsMidAnswerClosesTheFetchsConnection @ fetch-cancel-closes-connection' \
    '  if (d->conn != NULL) {
    (void)gnio_conn_close(d->conn, GNIO_END_LOCAL);' \
    '  if (0 && d->conn != NULL) {
    (void)gnio_conn_close(d->conn, GNIO_END_LOCAL);'

plant fetch-ldap-only-hard src/fetcher.c testFetcher \
  'Fetcher.ACertificateWithNothingToFetchIsDecidedByThePolicyAtOnce @ fetch-ldap-only-hard' \
    '  Susp * s = ctx;
  (void)gtls_conn_revocation_unavailable(s->handshake, index);' \
    '  Susp * s = ctx;
  (void)s;
  (void)index;'

# A dial canceled before it connected is reported by nothing, so its record is
# freed by the cancel (and the loop's with it).
plant fetch-canceled-dial-freed src/fetcher.c testFetcher \
  'Fetcher.AConnectionThatEndsMidDialTakesTheDialWithIt @ fetch-close-cancels-dial' \
    '  d->guard--;
  dial_settle(d);
}' \
    '  d->guard--;
}'

# A dial ends at the URL clock of the fetch that made it, so a handshake that
# joined it late does not extend it.
plant fetch-dial-unbounded src/fetcher.c testFetcher \
  'Fetcher.ADialIsEndedByTheClockOfTheFetchThatMadeIt @ fetch-dial-unbounded' \
    '  o.dial_ms = lf->url_ms;' \
    '  o.dial_ms = 3600000;'

plant fetch-oom-nothing-held-dial src/fetcher.c testFetcher \
  'Fetcher.MemoryRefusedAtEveryPointLeavesNothingHeld @ fetch-oom-nothing-held' \
    '    dial_unlink(d);
    gcu_allocator_free(lf->owner->budget_alloc, d);
    return r == GNIO_ERR_OOM' \
    '    dial_unlink(d);
    return r == GNIO_ERR_OOM'

plant fetch-oom-nothing-held-loop src/fetcher.c testFetcher \
  'Fetcher.MemoryRefusedAtEveryPointLeavesNothingHeld @ fetch-oom-nothing-held' \
    '  if (gcfetch_core_create(&fc, &lf->core) != GCFETCH_OK) {
    gcu_allocator_free(fetcher->budget_alloc, lf);' \
    '  if (gcfetch_core_create(&fc, &lf->core) != GCFETCH_OK) {'

plant configure-not-looked-at src/fetcher.c testFetcher \
  'Fetcher.NewClocksApplyToTheNextHandshakeAndNotToOneThatWaits @ configure-clocks' \
    '    lf_refresh(lf);
' \
    '    (void)lf_refresh;
'

# The cap every loop shares stays as it was made.
plant configure-byte-cap-kept src/fetcher.c testFetcher \
  'Fetcher.ANewByteCapAppliesAtOnce @ configure-byte-cap' \
    '  gcu_atomic_size_store(&fetcher->max_bytes, settings->max_bytes_in_flight);
' \
    ''

# The fetch has the new URL clock and its dial the old.
plant configure-dial-clock-kept src/fetcher.c testFetcher \
  'Fetcher.ANewUrlClockIsTheDialsToo @ configure-dial-clock' \
    '    lf->url_ms = fetcher->settings.url_ms;
' \
    ''

plant configure-unvalidated src/fetcher.c testFetcher \
  'Fetcher.SettingsThatAreRefusedChangeNothing @ configure-validates' \
    '  if (fetcher == NULL || gcfetch_settings_validate(settings) != GCFETCH_OK) {' \
    '  if (fetcher == NULL || settings == NULL) {'

plant create-unvalidated src/fetcher.c testFetcher \
  'FetcherConfig.WhatIsRefused @ create-validates' \
    '  if (config == NULL || config->budget == NULL ||
      gcfetch_settings_validate(&config->settings) != GCFETCH_OK) {' \
    '  if (config == NULL || config->budget == NULL) {'

plant create-resolver-undestroyable src/fetcher.c testFetcher \
  'FetcherConfig.WhatIsRefused @ create-owned-resolver' \
    '          (config->own_resolver && resolver->destroy == NULL))) {' \
    '          (0 && resolver->destroy == NULL))) {'

# A field value that could carry a line of its own.
plant create-agent-any-octet src/fetcher.c testFetcher \
  'FetcherConfig.WhatIsRefused @ create-agent' \
    '    if (text[i] < 0x20 || text[i] > 0x7E) {' \
    '    if (text[i] == 0x7F) {'

plant destroy-resolver-kept src/fetcher.c testFetcher \
  'FetcherConfig.AResolverIsDestroyedOnlyByAnOwnerThatWasMade @ destroy-owned-resolver' \
    '  if (fetcher->own_resolver) {' \
    '  if (0 && fetcher->own_resolver) {'

plant destroy-with-work src/fetcher.c testFetcher \
  'Fetcher.OneWithWorkIsNotDestroyedAndGoesOn @ destroy-refused' \
    '  if (left != 0) {
    return GCFETCH_ERR_REFUSED;' \
    '  if (left != 0) {
    return GCFETCH_OK;'

# A loop's record off the list before its memory is back.
plant revocation-freed-uncounted src/fetcher.c testFetcher \
  'Fetcher.ALoopsRecordIsCountedUntilItIsFreed @ revocation-freed-counted' \
    '  gcfetch_core_destroy(lf->core);
  gcu_allocator_free(fetcher->budget_alloc, lf);
  (void)GCU_MUTEX_UNLOCK(fetcher->lock);' \
    '  (void)GCU_MUTEX_UNLOCK(fetcher->lock);
  gcfetch_core_destroy(lf->core);
  gcu_allocator_free(fetcher->budget_alloc, lf);'

plant revocation-unmade-uncounted src/fetcher.c testFetcher \
  'Fetcher.MemoryRefusedAtEveryPointLeavesNothingHeld @ revocation-unmade-counted' \
    '        tally(&fetcher->counts.unavailable, 1);
' \
    ''

plant count-asked-lost src/fetcher.c testFetcher \
  'Fetcher.TwoHandshakesAtOnceShareOneFetch @ count-asked' \
    '  tally(&to->asked, now.asked - was->asked);
' ''
plant count-shared-as-dial src/fetcher.c testFetcher \
  'Fetcher.TwoHandshakesAtOnceShareOneFetch @ count-shared' \
    '  tally(&to->shared, now.shared - was->shared);' \
    '  tally(&to->dials, now.shared - was->shared);'
plant count-folded-twice src/fetcher.c testFetcher \
  'Fetcher.TwoHandshakesAtOnceShareOneFetch @ count-folded-once' \
    '  lf->folded = now;' ''
plant count-answered-lost src/fetcher.c testFetcher \
  'Fetcher.TheCountsOutliveTheLoopsRecord @ count-answered' \
    '  tally(&to->answered, now.answered - was->answered);' \
    '  tally(&to->unavailable, now.answered - was->answered);'
plant count-dials-lost src/fetcher.c testFetcher \
  'Fetcher.TheCountsOutliveTheLoopsRecord @ count-dials' \
    '  tally(&to->dials, now.dials - was->dials);
' ''
plant count-unavailable-lost src/fetcher.c testFetcher \
  'Fetcher.AResponderThatNeverAnswersIsGivenUpAtTheClocks @ count-unavailable' \
    '  tally(&to->unavailable, now.unavailable - was->unavailable);
' ''
plant count-clocks-swapped src/fetcher.c testFetcher \
  'Fetcher.AResponderThatNeverAnswersIsGivenUpAtTheClocks @ count-clocks' \
    '  tally(&to->fetch_timeouts, now.late - was->late);
  tally(&to->url_timeouts, now.urls_late - was->urls_late);' \
    '  tally(&to->fetch_timeouts, now.urls_late - was->urls_late);
  tally(&to->url_timeouts, now.late - was->late);'

# ---- Run what was queued above ---------------------------------------------------

run_queued

# ---- The verdict: the last thing in this file ------------------------------------
#
# EVERY `plant` LINE BELONGS ABOVE THIS BLOCK. This is the only place `fail`
# is read, and it ends the script with `exit`: a plant written below it never
# runs, and the count below, which is of the `plant` lines in this file against
# the plants that ran, turns the gate red for it. "No red line in the log" and "the exit status" are two different
# readings, and this block exists so that the second is the gate.
# A tag in the tests must have a plant: a tag is a promise that the test is
# seen to fail, and one nobody planted is a test never seen to.
untagged=''
for f in tests/unit/test_*.cpp tests/*.h; do
  [ -f "$f" ] || continue
  for tag in $(grep -o '\[check: [A-Za-z0-9_-]*\]' "$f" | sed 's/^\[check: //; s/\]$//' | sort -u); do
    grep -q " @ $tag'" "$0" || untagged="$untagged $f:$tag"
  done
done
if [ -n "$untagged" ]; then
  printf 'check-defects: tags with no plant:%s\n' "$untagged" >&2
  fail=1
fi
n_only=0
for only in ${GHOTI_PLANT_ONLY:-}; do
  n_only=$((n_only + 1))
  if [ ! -e "$QUEUE/only.$n_only" ]; then
    printf 'check-defects: GHOTI_PLANT_ONLY: %s matches no plant\n' "$only" >&2
    fail=1
  fi
done
expected=$(grep -c '^plant ' "$0")
if [ "$total" -ne "$expected" ]; then
  printf 'check-defects: %s plant lines in %s, %s of them run: a plant below the verdict, or one that did not run\n' \
    "$expected" "$0" "$total" >&2
  fail=1
fi
if [ $((caught + skipped + failed_plants)) -ne "$total" ]; then
  printf 'check-defects: %s plants run, %s caught, %s skipped, %s failed: the counts do not add up\n' \
    "$total" "$caught" "$skipped" "$failed_plants" >&2
  fail=1
fi
if [ $fail -ne 0 ]; then
  printf '\033[0;31mcheck-defects: FAILED (%s plants, %s caught, %s failed)\033[0m\n' \
    "$total" "$caught" "$failed_plants" >&2
  exit 1
fi
printf 'check-defects: %s plants run, %s caught by their named test\n' \
  "$((total - skipped))" "$caught"
if [ $skipped -gt 0 ]; then
  printf 'check-defects: a partial run, not the gate: %d plants skipped by GHOTI_PLANT_ONLY\n' \
    "$skipped"
  exit 0
fi
printf '\033[0;32mEvery planted defect turns the tests red.\033[0m\n'
exit 0
