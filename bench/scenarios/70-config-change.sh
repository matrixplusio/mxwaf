# Scenario config-change: under steady load on bench.example.com, add a new
# route (late.example.com) and change the loaded route itself (a response
# header). Records how long until the new route answers and every non-200 the
# steady load got meanwhile.
# shellcheck shell=bash
scenario_config_change() {
  local id probe_id pid_load pid_probe t0 dur=60
  id="$(mid config-change-load)"
  probe_id="$(mid config-change-new-route)"
  fortio_run "$id" config-change steady-load-during-changes 1000 -c "$CONNECTIONS" -t "${dur}s" \
    "http://bench.example.com/" &
  pid_load=$!
  sleep 20
  tools_exec probe -addr "$GW_ADDR:80" -host late.example.com -path / -interval 20ms -timeout 120s \
    > "$RUN_DIR/raw/$probe_id.json" 2> "$RUN_DIR/raw/$probe_id.log" &
  pid_probe=$!
  sleep 1
  t0="$(now_ns)"
  ROUTE_NAME=late ROUTE_HOST=late.example.com apply_tpl "$BENCH_DIR/scenarios/manifests/route-extra.yaml"
  wait "$pid_probe" || log "config-change: the new route never answered"
  jq --arg gw "$GW_ID" --arg t0 "$t0" '{gateway: $gw, waf: "off", tool: "benchtool-probe", scenario: "config-change",
      case: "new-route", convergence_ms: (if .first_ok_unix_nano > 0 then ((.first_ok_unix_nano - ($t0|tonumber)) / 1e6) else null end)}' \
    "$RUN_DIR/raw/$probe_id.json" > "$RUN_DIR/raw/$probe_id.meta.json" || true
  sleep 10
  # A change to the very route under load: the gateway must swap it without
  # failing requests in flight.
  k -n bench-demo patch httproute bench --type json -p '[{"op":"add","path":"/spec/rules/0/filters","value":[{"type":"ResponseHeaderModifier","responseHeaderModifier":{"set":[{"name":"X-Bench-Changed","value":"1"}]}}]}]' >&2
  wait "$pid_load" || log "config-change: the steady load failed"
  k -n bench-demo patch httproute bench --type json -p '[{"op":"remove","path":"/spec/rules/0/filters"}]' >&2 || true
  k -n bench-demo delete httproute late --ignore-not-found >&2
}
