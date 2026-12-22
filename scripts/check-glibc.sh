#!/usr/bin/env bash
# Fails when an ELF file needs a newer glibc than the oldest system the host
# packages support. A binary built against a newer glibc may name symbol
# versions an older one lacks, and then does not start at all there
# ("version GLIBC_2.35 not found"); the build image, not the code, decides it.
#
#   scripts/check-glibc.sh 2.34 envoy libmxwaf.so
#
# Needs readelf (binutils).
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 MAX_GLIBC FILE..." >&2
  exit 2
fi
max=$1
shift
command -v readelf >/dev/null || { echo "readelf not found (binutils)" >&2; exit 2; }

status=0
for f in "$@"; do
  # Only the version needs section: the versions this file asks of its
  # libraries, not any it defines itself.
  needed=$(readelf -V --wide "$f" \
    | awk '/^Version needs section/ {in_needs=1; next} /^Version (definition|symbols) section/ {in_needs=0} in_needs' \
    | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -V -u)
  if [ -z "$needed" ]; then
    echo "$f: needs no versioned glibc symbols"
    continue
  fi
  highest=$(printf '%s\n' "$needed" | tail -n 1)
  if [ "$(printf '%s\n%s\n' "$highest" "$max" | sort -V | tail -n 1)" != "$max" ]; then
    echo "$f: needs GLIBC_$highest, newer than the supported GLIBC_$max" >&2
    status=1
  else
    echo "$f: needs at most GLIBC_$highest (supported: $max)"
  fi
done
exit $status
