#!/usr/bin/env bash
# Latency and throughput of the gateway with and without the mxwaf filter,
# on the local Docker. See README.md in this directory.
#
#   deploy/bench/bench.sh [duration] [connections]    default 15s, 16
#
# Needs `hey` (github.com/rakyll/hey) and the rule set
# (scripts/fetch-crs.sh). Starts and removes only its own containers and
# network, all named mxwaf-bench*.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/deploy/bench"
duration="${1:-15s}"
connections="${2:-16}"
crs="${MXWAF_CRS_DIR:-$root/third_party/coreruleset}"
work="$(mktemp -d)"
trap 'docker rm -f mxwaf-bench-gw mxwaf-bench-backend >/dev/null 2>&1 || true
      docker network rm mxwaf-bench >/dev/null 2>&1 || true
      rm -rf "$work"' EXIT

command -v hey >/dev/null || { echo "bench: hey is not installed" >&2; exit 1; }
[ -d "$crs/rules" ] || { echo "bench: no rule set at $crs; run scripts/fetch-crs.sh" >&2; exit 1; }

docker build -q -f "$root/deploy/Dockerfile" --target gateway \
  --build-context "crs=$crs" --build-arg VERSION="$(cat "$root/VERSION")" \
  -t mxwaf-gateway:bench "$root" >/dev/null
docker network create mxwaf-bench >/dev/null
docker run -d --rm --name mxwaf-bench-backend --network mxwaf-bench \
  ghcr.io/coreruleset/albedo:0.3.0@sha256:843ed01d28f48b594dcc0278ea9403175a0bf40ec065432040b796f589e89507 \
  --port 80 >/dev/null

python3 - "$work" <<'PY'
import sys
work = sys.argv[1]
open(f"{work}/form.txt", "w").write("&".join(f"field{i}=" + "x" * 50 for i in range(20)))
open(f"{work}/json.txt", "w").write(
    "{" + ", ".join(f'"field{i}": "' + "x" * 1000 + '"' for i in range(100)) + "}")
PY

# Requests a browser would send. Without them the rule set treats the load
# tool as a scanner (numeric Host, no Accept, `Content-Type: text/html` on a
# GET), and what is measured is blocking, not inspection.
headers=(-host example.com
  -H "Accept: text/html,application/json;q=0.9"
  -H "Accept-Language: en-US,en;q=0.5"
  -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0")
summary() {
  awk '/Requests\/sec/{rps=$2} / 50%/{p50=$3} / 90%/{p90=$3} / 99%/{p99=$3}
       /^  \[[0-9][0-9][0-9]\]/{codes=codes $1 $2 " "}
       END{printf "rps=%s p50=%ss p90=%ss p99=%ss %s\n", rps, p50, p90, p99, codes}'
}

run() {
  local config="$1"
  local wasm=()
  if [ "$config" = coraza ]; then
    wasm=(-v "$coraza/coraza-proxy-wasm.wasm:/etc/envoy/coraza-proxy-wasm.wasm:ro")
  fi
  docker run -d --rm --name mxwaf-bench-gw --network mxwaf-bench \
    -p 127.0.0.1:18080:8080 -v "$here/$config.yaml:/etc/envoy/bench.yaml:ro" ${wasm[@]+"${wasm[@]}"} \
    --entrypoint envoy mxwaf-gateway:bench \
    -c /etc/envoy/bench.yaml --concurrency 4 --log-level warn >/dev/null
  local code=""
  for _ in $(seq 1 60); do
    code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/ || true)"
    [ "$code" = 200 ] && break
    sleep 1
  done
  echo "## $config"
  printf "GET, 2 query arguments          "
  hey -z "$duration" -c "$connections" "${headers[@]}" -T application/x-www-form-urlencoded \
    "http://127.0.0.1:18080/search?q=hello&page=2" | summary
  printf "POST form, 20 fields x 50 B     "
  hey -z "$duration" -c "$connections" "${headers[@]}" -m POST \
    -T application/x-www-form-urlencoded -D "$work/form.txt" http://127.0.0.1:18080/submit | summary
  printf "POST JSON, 100 fields x 1 KB    "
  hey -z "$duration" -c "$connections" "${headers[@]}" -m POST \
    -T application/json -D "$work/json.txt" http://127.0.0.1:18080/api | summary
  docker stop mxwaf-bench-gw >/dev/null
}

# The comparison runs when its plugin has been fetched (fetch-coraza.sh).
coraza="${MXWAF_CORAZA_DIR:-$root/third_party/coraza-proxy-wasm}"
configs=(plain waf)
[ -f "$coraza/coraza-proxy-wasm.wasm" ] && configs+=(coraza)

# Alternated, so that a change in what else the machine is doing falls on
# all of them.
for _ in 1 2; do
  for config in "${configs[@]}"; do
    run "$config"
  done
done
