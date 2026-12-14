# Scenario https: TLS termination at the gateway. Keep-alive latency at fixed
# rates, then new connections (a full handshake per request) at fixed rates.
# The client verifies the run's test CA; nothing is skipped.
# shellcheck shell=bash
scenario_https() {
  local url="https://bench.example.com/" r
  fortio_run "$(mid https-warmup)" https warmup "$MAX_RATE_START" -c "$CONNECTIONS" -t "$WARMUP_DURATION" "$url" || true
  for r in $FIXED_RATES; do
    fortio_run "$(mid "https-keepalive-$r")" https keepalive "$r" -c "$CONNECTIONS" -t "$STEP_DURATION" "$url" || return 1
  done
  for r in $NEW_CONN_RATES; do
    fortio_run "$(mid "https-newconn-$r")" https new-connection "$r" -c "$CONNECTIONS" -t "$STEP_DURATION" \
      -keepalive=false "$url" || return 1
  done
}
