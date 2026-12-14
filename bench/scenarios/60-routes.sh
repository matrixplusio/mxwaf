# Scenario routes: ROUTE_COUNT HTTPRoutes, one host each, created in one
# apply. Records the time from the apply to the last route answering (the
# probe's clock against this machine's; one machine, so the same clock up to
# the VM's drift), then latency at a fixed rate on a route in the middle.
# shellcheck shell=bash
scenario_routes() {
  local f="$RUN_DIR/rendered/$GW_ID-routes.yaml" i last t0 t1 id pid
  : > "$f"
  for (( i = 0; i < ROUTE_COUNT; i++ )); do
    ROUTE_NAME="$(printf 'r-%04d' "$i")" ROUTE_HOST="$(printf 'r-%04d.example.com' "$i")" \
      render "$BENCH_DIR/scenarios/manifests/route-extra.yaml" >> "$f"
    printf -- '---\n' >> "$f"
  done
  last="$(printf 'r-%04d.example.com' $(( ROUTE_COUNT - 1 )))"
  id="$(mid "routes-$ROUTE_COUNT")"
  tools_exec probe -addr "$GW_ADDR:80" -host "$last" -path / -interval 50ms -timeout 600s \
    > "$RUN_DIR/raw/$id.json" 2> "$RUN_DIR/raw/$id.log" &
  pid=$!
  sleep 2
  t0="$(now_ns)"
  k apply --server-side -f "$f" > /dev/null || { kill "$pid"; return 1; }
  t1="$(now_ns)"
  wait "$pid" || log "routes: the last route never answered"
  jq --arg gw "$GW_ID" --arg t0 "$t0" --arg t1 "$t1" --argjson n "$ROUTE_COUNT" '
    {gateway: $gw, waf: "off", tool: "benchtool-probe", scenario: "routes", case: "apply-to-last-route", target: $n,
     apply_ms: ((($t1|tonumber) - ($t0|tonumber)) / 1e6),
     convergence_ms: (if .first_ok_unix_nano > 0 then ((.first_ok_unix_nano - ($t0|tonumber)) / 1e6) else null end)}' \
    "$RUN_DIR/raw/$id.json" > "$RUN_DIR/raw/$id.meta.json" || true
  fortio_run "$(mid "routes-$ROUTE_COUNT-latency")" routes latency-with-routes 1000 -c "$CONNECTIONS" \
    -t "$STEP_DURATION" "http://$(printf 'r-%04d.example.com' $(( ROUTE_COUNT / 2 )))/" || true
  k delete httproute -n bench-demo -l mxwaf-bench-extra=true --wait=true > /dev/null
}
