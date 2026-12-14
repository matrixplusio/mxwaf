#!/usr/bin/env bash
# 取回测试用的 OWASP 核心规则集，版本与提交哈希都钉死。
# Fetch the OWASP Core Rule Set used as the test corpus, pinned by tag and commit.
#
# 语料不入库（Apache-2.0，体积大，且要能明确知道测的是哪个版本）。
# The corpus is not committed: it is large, and the exact version under test must be explicit.
set -euo pipefail

TAG=v4.30.0
COMMIT=e03a4f6dabc7a30ebd8c52c97d28a154f590a48f
DEST="$(cd "$(dirname "$0")/.." && pwd)/third_party/coreruleset"

if [ -d "$DEST/.git" ] && [ "$(git -C "$DEST" rev-parse HEAD)" = "$COMMIT" ]; then
  echo "coreruleset $TAG already present"
  exit 0
fi
[ ! -e "$DEST" ] || { echo "$DEST exists but is not coreruleset $TAG ($COMMIT); remove it first" >&2; exit 1; }

mkdir -p "$(dirname "$DEST")"
git clone --quiet --depth 1 --branch "$TAG" https://github.com/coreruleset/coreruleset "$DEST"
actual=$(git -C "$DEST" rev-parse HEAD)
# 标签可以被移动，哈希不会：对不上就拒绝使用。
# A tag can be moved, a commit hash cannot: refuse the checkout on mismatch.
[ "$actual" = "$COMMIT" ] || { echo "commit mismatch: got $actual, want $COMMIT" >&2; exit 1; }
echo "coreruleset $TAG ($COMMIT) fetched"
