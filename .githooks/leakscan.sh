#!/usr/bin/env bash
#
# 内容扫描，pre-commit、pre-push 与 `make leakscan` 共用。
# Content scan shared by pre-commit, pre-push and `make leakscan`.
#
# 这个仓库是公开的：真实环境的地址、主机名、凭证，以及取自生产环境的运行数字，都不能进来。
# This repository is public: real addresses, host names, credentials and figures
# taken from a production environment must never enter it.
#
# 用法 / Usage: leakscan_lines < input
#   每行「位置<TAB>文本」；位置只用于报告。命中时打印到 stderr 并返回 1。
#   Each line is "location<TAB>text"; the location is only used for reporting.
#   Prints hits to stderr and returns 1.
#
# 行尾带 leakscan:example 的行跳过「来源表述」与「凭证」两项，留给讲解规则本身的文字。
# 它跳不过地址与本地字典：真实地址和真实名字没有「作为示例」的合法用法。
# A line ending in leakscan:example skips the "production claim" and "credential"
# checks, for text that explains the rules. It never skips the address and
# dictionary checks: a real address or name has no legitimate use as an example.

# 具体数字 / A concrete figure: 四位以上整数、千分位数、带单位的数。
LEAKSCAN_QTY='[0-9]{4,}|[0-9]{1,3}(,[0-9]{3})+|[0-9]+(\.[0-9]+)? ?([kKwWM]\+?|万|亿|台|条|次|个|行|GB|TB|MB|%|/天|/秒|/周|ms|us|秒|hosts|nodes|rps|qps)'

# 文档用地址白名单。只列允许的，不列禁止的：黑名单等于把真实网段写进公开仓库。
# Allow-list of documentation addresses. Only what is allowed is listed: a
# deny-list would itself publish the real ranges.
LEAKSCAN_ADDR_OK='^(10\.0\.|127\.|169\.254\.|172\.16\.|192\.0\.2\.|192\.168\.[01]\.|198\.51\.100\.|203\.0\.113\.|0\.0\.0\.0([[:space:]]|$)|255\.255\.255\.255([[:space:]]|$)|8\.8\.[84]\.[84]([[:space:]]|$)|1\.1\.1\.1([[:space:]]|$)|[0-9]\.[0-9]+\.[0-9]+\.[0-9]+([[:space:]]|$))'

# 形态明确的凭证。只收误报率低的。
# Credentials with an unambiguous shape; only low-false-positive patterns.
LEAKSCAN_SECRET='-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9_-]{20,}|"private_key_id"[[:space:]]*:[[:space:]]*"[0-9a-f]{20,}|--password[ =][A-Za-z0-9!@#%^&*+/=_.-]{8,}|://[A-Za-z0-9_.-]+:[A-Za-z0-9!%^&*+=_.-]{8,}@'  # leakscan:example

leakscan_dir() {
  cd "$(dirname "${BASH_SOURCE[0]}")" && pwd
}

leakscan_lines() {
  # Byte semantics: under a UTF-8 locale sed stops at the first invalid byte
  # (a PNG, say), and every line after it went unscanned while the scan still
  # reported clean.
  local LC_ALL=C
  export LC_ALL
  local dir root input hits=0 out
  dir="$(leakscan_dir)"
  root="$(git rev-parse --show-toplevel 2>/dev/null || dirname "$dir")"
  input="$(cat)"
  [ -z "$input" ] && return 0

  report() { # $1 title  $2 hits
    [ -z "$2" ] && return
    echo "✗ $1" >&2
    echo "$2" | head -8 | cut -c1-160 | sed 's/^/    /' >&2
    local n; n=$(echo "$2" | wc -l | tr -d ' ')
    [ "$n" -gt 8 ] && echo "    … $n lines" >&2
    hits=1
  }

  # 规则只作用于 TAB 之后的文本：位置列里的行号、sha、路径不参与判断。
  # Rules apply only to the text after the TAB, never to the location column.
  local T=$'\t'
  txt() { printf '^[^%s]*%s.*(%s)' "$T" "$T" "$1"; }

  local checked
  checked="$(echo "$input" | grep -vE "$(txt 'leakscan:example')" || true)"

  # 1. 地址 / Addresses. 先剥掉紧跟 / 或 - 的四段数字（版本号）。
  out="$(echo "$input" | sed -E 's#[/-][0-9]{1,3}(\.[0-9]{1,3}){3}##g' | awk -F'\t' '{
      s=$2
      while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
        ip=substr(s, RSTART, RLENGTH); s=substr(s, RSTART+RLENGTH)
        n=split(ip, p, "."); ok=1
        for (i=1;i<=4;i++) if (length(p[i])>3) ok=0
        if (ok) print ip "\t" $1
      }}' | grep -vE "$LEAKSCAN_ADDR_OK" | awk -F'\t' '{print $2 ": " $1}' | sort -u || true)"
  report "IP 地址不在文档白名单内，改用 203.0.113.x / 10.0.0.x · address outside the documentation ranges:" "$out"

  # 2. 本地字典 / Local dictionary: 真实主机名、域名、项目名、地址段，不入库。
  local dict="$root/.production-identifiers"
  if [ -f "$dict" ]; then
    local terms; terms="$(grep -vE '^[[:space:]]*(#|$)' "$dict" | tr -d '\r')"
    if [ -n "$terms" ]; then
      out="$(echo "$input" | LC_ALL=C grep -iF "$terms" || true)"
      report "命中 .production-identifiers 登记的环境标识 · matches a registered environment identifier:" "$out"
    fi
  fi

  # 3. 来源表述 / Production claim: 生产来源标记 + 具体数字。
  out="$(echo "$checked" | grep -iE -f <(grep -vE '^[[:space:]]*(#|$)' "$dir/prod-claim-patterns" \
                                           | while IFS= read -r p; do txt "$p"; echo; done) \
         | grep -E "$(txt "$LEAKSCAN_QTY")" || true)"
  report "「生产来源 + 具体数字」，数字换量级或只留机制 · a figure attributed to production:" "$out"

  # 4. 凭证 / Credentials.
  out="$(echo "$checked" | grep -E -- "$(txt "$LEAKSCAN_SECRET")" | grep -vE '(:|--password[ =])(<|\$\{|\$[A-Z]|\*\*\*|pass(word)?@|x{3,})' || true)"
  report "疑似凭证 · looks like a credential:" "$out"

  return $hits
}

# 不应出现在公开仓库里的文件路径。
# Paths that must not enter the public repository.
LEAKSCAN_PATHS='(^|/)(local-reports|docs/internal)/|(^|/)\.production-identifiers$|\.(pem|key|p12|pfx|bundle|kubeconfig)$|(^|/)kubeconfig|(^|/)\.env$|\.(sql|tsv)\.gz$|push-approval'

leakscan_paths() { # stdin: one path per line
  local out
  out="$(grep -E "$LEAKSCAN_PATHS" || true)"
  if [ -n "$out" ]; then
    echo "✗ 不应进入公开仓库的文件 · files that must not be published:" >&2
    echo "$out" | head -8 | sed 's/^/    /' >&2
    return 1
  fi
  return 0
}
