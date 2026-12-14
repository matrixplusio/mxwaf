#!/usr/bin/env bash
# 取回 libinjection 原版，版本与提交哈希都钉死。只用它的测试语料与数据表来核对
# 我们的移植；它的代码不参与构建。
# Fetch upstream libinjection, pinned by tag and commit. Only its test corpus
# and data tables are used, to check our port against; none of its code is built.
#
# 不入库（BSD-3-Clause，见其 COPYING）。
# Not committed (BSD-3-Clause, see its COPYING).
set -euo pipefail

TAG=v4.0.0
COMMIT=211782219663f889f471650150df12b623c5766e
DEST="${MXWAF_LIBINJECTION_DIR:-$(cd "$(dirname "$0")/.." && pwd)/third_party/libinjection}"

if [ -d "$DEST/.git" ] && [ "$(git -C "$DEST" rev-parse HEAD)" = "$COMMIT" ]; then
  echo "libinjection $TAG already present"
  exit 0
fi
[ ! -e "$DEST" ] || { echo "$DEST exists but is not libinjection $TAG ($COMMIT); remove it first" >&2; exit 1; }

mkdir -p "$(dirname "$DEST")"
git clone --quiet --depth 1 --branch "$TAG" https://github.com/libinjection/libinjection "$DEST"
actual=$(git -C "$DEST" rev-parse HEAD)
# 标签可以被移动，哈希不会：对不上就拒绝使用。
# A tag can be moved, a commit hash cannot: refuse the checkout on mismatch.
[ "$actual" = "$COMMIT" ] || { echo "commit mismatch: got $actual, want $COMMIT" >&2; exit 1; }
echo "libinjection $TAG ($COMMIT) fetched"
