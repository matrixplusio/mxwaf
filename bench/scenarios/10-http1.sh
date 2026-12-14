# Scenario http1: HTTP/1.1, small (128 B) answers, keep-alive. Latency
# percentiles at fixed rates, then the highest rate within the p99 bound.
# shellcheck shell=bash
scenario_http1() {
  local url="http://bench.example.com/" r
  fortio_run "$(mid http1-warmup)" http1 warmup "$MAX_RATE_START" -c "$CONNECTIONS" -t "$WARMUP_DURATION" "$url" || true
  for r in $FIXED_RATES; do
    fortio_run "$(mid "http1-fixed-$r")" http1 fixed "$r" -c "$CONNECTIONS" -t "$STEP_DURATION" "$url" || return 1
  done
  max_rate "$(mid http1-max)" http1 "$MAX_RATE_START" "$url"
}
