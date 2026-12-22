#!/usr/bin/env bash
# Builds the host package (docs/design/host.md) on this machine:
#
#   scripts/package-host.sh amd64|arm64 OUT_DIR
#
# out: OUT_DIR/mxwaf-<version>-linux-<arch>.tar.gz and its .sha256, holding
# bin/, lib/, share/{crs,ui,geoip}/ and packaging/host/. The region database
# is GEOIP_MMDB, an unpacked DB-IP Lite country mmdb. The version is
# 0.1.0-host.<commit> unless VERSION is set; a tree with changes is refused
# (ALLOW_DIRTY=1 builds it anyway, marked -dirty).
#
# What CI would check runs here, since the package is built locally:
# `make test` (SKIP_TESTS=1 skips it, marked -untested), the UI's build and
# tests, and the glibc check of every native binary, inside Rocky Linux 9.
#
# Build each architecture on a machine of that architecture: under QEMU
# emulation rustc crashes. NATIVE_DIR=<dir> takes the native parts (the
# out stage of deploy/host/Dockerfile, built for $arch on such a machine)
# from <dir> instead, so the rest can be built and tested here.
set -euo pipefail

arch=${1:-}
case "$arch" in
  amd64) machine=x86_64 ;;
  arm64) machine=arm64 ;;
  *) echo "usage: $0 amd64|arm64 OUT_DIR" >&2; exit 2 ;;
esac
root=$(cd "$(dirname "$0")/.." && pwd)
# Outside the tree: the package must not make it dirty.
out=${2:?usage: $0 amd64|arm64 OUT_DIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
case "$out/" in "$root"/*) echo "OUT_DIR must be outside the tree" >&2; exit 2 ;; esac
cd "$root"

here=$(uname -m)
[ "$here" = aarch64 ] && here=arm64
native=${NATIVE_DIR:-}
if [ -n "$native" ]; then
  native=$(cd "$native" && pwd)
  for f in bin/envoy bin/mxwaf-rules lib/libmxwaf.so share/crs/rules share/crs/mxwaf-setup.conf share/crs/mxwaf-defaults.conf share/crs/inventory.json; do
    [ -e "$native/$f" ] || { echo "NATIVE_DIR has no $f" >&2; exit 2; }
  done
  # A NATIVE_DIR built before a rule file was added has an inventory that does
  # not name it; the control plane would then check exclusions by id range.
  grep -q '"path":"/opt/mxwaf/current/share/crs/mxwaf-setup.conf"' "$native/share/crs/inventory.json" ||
    { echo "NATIVE_DIR/share/crs/inventory.json predates mxwaf-setup.conf; rebuild the native parts" >&2; exit 2; }
  for f in mxwaf-setup.conf mxwaf-defaults.conf; do
    cmp -s "$native/share/crs/$f" "deploy/crs/$f" ||
      { echo "NATIVE_DIR/share/crs/$f differs from deploy/crs/$f; rebuild the native parts" >&2; exit 2; }
  done
  case "$arch" in amd64) elf='x86-64' ;; arm64) elf='aarch64|ARM aarch64' ;; esac
  for f in bin/envoy bin/mxwaf-rules lib/libmxwaf.so; do
    file -b "$native/$f" | grep -Eq "ELF 64-bit .*($elf)" ||
      { echo "NATIVE_DIR/$f is not a linux $arch binary: $(file -b "$native/$f")" >&2; exit 2; }
  done
elif [ "$here" != "$machine" ] && [ "${ALLOW_EMULATION:-}" != 1 ]; then
  echo "building $arch on $(uname -m) would run rustc under emulation, where it crashes; build on a $arch machine (ALLOW_EMULATION=1 tries anyway)" >&2
  exit 2
fi
for need in packaging/host/install.sh ui/package.json third_party/coreruleset/rules; do
  [ -e "$need" ] || { echo "missing $need (run scripts/fetch-crs.sh for the rule set)" >&2; exit 2; }
done
# The region database the package carries (DB-IP Lite country, CC BY 4.0):
# fetched once a month by hand and kept outside the tree, never committed.
geoip_mmdb=${GEOIP_MMDB:-}
if [ -z "$geoip_mmdb" ] || [ ! -f "$geoip_mmdb" ] || [ -L "$geoip_mmdb" ] || [ ! -s "$geoip_mmdb" ]; then
  echo "no region database at $geoip_mmdb: download DB-IP's Lite country database (https://db-ip.com/db/download/ip-to-country-lite), unpack it and give its path in GEOIP_MMDB" >&2
  exit 2
fi
case "$(head -c 2 "$geoip_mmdb" | od -An -tx1 | tr -d ' \n')" in
  1f8b) echo "$geoip_mmdb is gzipped; unpack it first" >&2; exit 2 ;;
esac

suffix=
if [ -n "$(git status --porcelain)" ]; then
  [ "${ALLOW_DIRTY:-}" = 1 ] || { echo "the tree has changes; commit them, or ALLOW_DIRTY=1" >&2; exit 2; }
  suffix=-dirty
fi
if [ "${SKIP_TESTS:-}" = 1 ]; then
  echo "warning: make test skipped; the package is marked -untested" >&2
  suffix=$suffix-untested
else
  make test
fi
version=${VERSION:-0.1.0-host.$(git rev-parse --short HEAD)}$suffix
case "$version" in
  *[!A-Za-z0-9.+-]*|"") echo "VERSION may hold letters, digits, . + - only" >&2; exit 2 ;;
esac
name=mxwaf-$version-linux-$arch

work=$(mktemp -d "${TMPDIR:-/tmp}/mxwaf-package.XXXXXX")
trap 'rm -rf "$work"' EXIT
stage=$work/$name
mkdir -p "$stage/bin" "$stage/lib" "$stage/share" "$stage/packaging"

echo "== Go programs ($version)"
ldflags="-buildid= -X github.com/matrixplusio/mxwaf/controlplane/version.Version=$version"
for cmd in mxwaf-controlplane-file mxwaf-render mxwaf-events mxwaf-eventstore; do
  (cd controlplane && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags="$ldflags" -o "$stage/bin/$cmd" "./cmd/$cmd")
done

echo "== native parts on Rocky Linux 9 ($arch)"
if [ -n "$native" ]; then
  # The glibc check below still runs on what is taken.
  cp -R "$native" "$work/native"
else
  docker buildx build --platform "linux/$arch" -f deploy/host/Dockerfile \
    --build-context crs=third_party/coreruleset \
    --output "type=local,dest=$work/native" .
fi
cp "$work/native/bin/envoy" "$work/native/bin/mxwaf-rules" "$stage/bin/"
cp "$work/native/lib/libmxwaf.so" "$stage/lib/"
cp -R "$work/native/share/crs" "$stage/share/crs"

echo "== glibc"
# In the build's own base image, which has binutils; pinned as the
# Dockerfile pins it.
rocky=$(sed -n 's/^ARG ROCKY_IMAGE=//p' deploy/host/Dockerfile)
if [ "$here" != "$machine" ]; then
  # A Docker image store without containerd keeps one platform per index
  # digest, so the other one is run by its own digest inside that index.
  child=$(docker buildx imagetools inspect "$rocky" --format \
    "{{range .Manifest.Manifests}}{{if and (eq .Platform.OS \"linux\") (eq .Platform.Architecture \"$arch\")}}{{.Digest}}{{end}}{{end}}")
  [[ $child =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "not one linux/$arch image in $rocky: $child" >&2; exit 1; }
  rocky=${rocky%@*}@$child
fi
docker run --rm --platform "linux/$arch" -v "$root/scripts:/scripts:ro" -v "$stage:/pkg:ro" "$rocky" \
  sh -c 'command -v readelf >/dev/null || dnf -q -y install binutils >/dev/null; /scripts/check-glibc.sh 2.34 /pkg/bin/envoy /pkg/bin/mxwaf-rules /pkg/lib/libmxwaf.so'

echo "== UI"
# Always from the lockfile: a node_modules left from other work is not
# what the package is said to be built from.
(cd ui && npm ci --ignore-scripts && npm run build && npm test)
cp -R ui/dist "$stage/share/ui"

echo "== region database"
mkdir -p "$stage/share/geoip"
cp "$geoip_mmdb" "$stage/share/geoip/dbip-country-lite.mmdb"
# The licence asks for this attribution wherever the data goes.
cat >"$stage/share/geoip/NOTICE" <<EOF
dbip-country-lite.mmdb: IP Geolocation by DB-IP (https://db-ip.com),
licensed under the Creative Commons Attribution 4.0 International License
(https://creativecommons.org/licenses/by/4.0/). Source file: $(basename "$geoip_mmdb")
EOF

# Only what is committed: an ignored or changed file under it would ship
# without being in the revision the package is named after.
if [ -n "$(git status --porcelain --ignored -- packaging/host)" ]; then
  echo "packaging/host has files that are not committed as they are:" >&2
  git status --porcelain --ignored -- packaging/host >&2
  exit 1
fi
cp -R packaging/host "$stage/packaging/host"
cp LICENSE "$stage/"

mkdir -p "$out"
tar -C "$work" -czf "$out/$name.tar.gz" "$name"
(cd "$out" && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256")
echo "== $out/$name.tar.gz"
cat "$out/$name.tar.gz.sha256"
