# Scenario websocket: hold N WebSocket connections (opened on a fixed
# schedule), one echo per connection every 5 s, and take the data plane's
# memory while they are all held. Per-connection memory = (held - idle) / held.
# shellcheck shell=bash
scenario_websocket() {
  local n hold id idle mid_stats ramp pid
  hold="${WS_HOLD%s}"
  case "$hold" in ''|*[!0-9]*) die "WS_HOLD must be whole seconds, like 60s" ;; esac
  for n in $WS_CONNECTIONS; do
    id="$(mid "ws-$n")"
    idle="$(dataplane_stats || true)"
    TOOLS_JOB_CPU="$LOAD_CPU" TOOLS_JOB_MEMORY="$LOAD_MEMORY" tools_exec ws -addr "$GW_ADDR:80" -host ws.example.com -path /ws -conns "$n" -rate "$WS_RATE" \
      -hold "${hold}s" -interval 5s > "$RUN_DIR/raw/$id.json" 2> "$RUN_DIR/raw/$id.log" &
    pid=$!
    ramp=$(( (n + WS_RATE - 1) / WS_RATE ))
    sleep $(( ramp + hold / 2 ))
    mid_stats="$(dataplane_stats || true)"
    wait "$pid" || log "ws $id exited non-zero"
    jq --arg gw "$GW_ID" --arg waf "${WAF_STATE:-off}" --arg idle "$idle" --arg held "$mid_stats" --argjson n "$n" '
      ($idle | split(" ")) as $a | ($held | split(" ")) as $b |
      {gateway: $gw, waf: $waf, tool: "benchtool-ws", scenario: "websocket", case: "connections", target: $n,
       dataplane_mem_bytes_idle: ($a[1] | tonumber? // null), dataplane_mem_bytes_held: ($b[1] | tonumber? // null),
       bytes_per_connection: (if ($a|length) == 2 and ($b|length) == 2 and .held_at_end > 0
         then ((($b[1]|tonumber) - ($a[1]|tonumber)) / .held_at_end) else null end)}' \
      "$RUN_DIR/raw/$id.json" > "$RUN_DIR/raw/$id.meta.json" || log "ws $id: no result"
  done
}
