#!/usr/bin/env bash
# 取回对照组用的 Coraza Envoy 插件，版本与 SHA-256 都钉死；只用于压测对比。
# Fetch the Coraza Envoy plugin used as the comparison, pinned by version and
# SHA-256; used for load-test comparison only.
#
# 不入库（Apache-2.0，见其仓库）。规则集打包在插件里，是 CRS 4.14.0。
# Not committed (Apache-2.0, see its repository). The rule set is built into
# the plugin: CRS 4.14.0.
set -euo pipefail

VERSION=0.6.0
SHA256=cca4e3c75cf6b2e615907f936a1b6dcd0955250e0fb7d3b1c2ecef807d84603c
DEST="${MXWAF_CORAZA_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/third_party/coraza-proxy-wasm}"

if [ -f "$DEST/coraza-proxy-wasm.wasm" ] && [ "$(cat "$DEST/VERSION" 2>/dev/null)" = "$VERSION" ]; then
  echo "coraza-proxy-wasm $VERSION already present"
  exit 0
fi
mkdir -p "$DEST"
zip="$(mktemp)"
trap 'rm -f "$zip"' EXIT
curl -fsSL --max-time 300 -o "$zip" \
  "https://github.com/corazawaf/coraza-proxy-wasm/releases/download/$VERSION/coraza-proxy-wasm-$VERSION.zip"
# The release can be replaced, the digest cannot: refuse a mismatch.
echo "$SHA256  $zip" | shasum -a 256 -c - >/dev/null || { echo "digest mismatch" >&2; exit 1; }
unzip -o -q "$zip" coraza-proxy-wasm.wasm -d "$DEST"
echo "$VERSION" > "$DEST/VERSION"
echo "coraza-proxy-wasm $VERSION fetched"
