# Release scenarios (R1-R6, and release-argo): two releases of the upstream,
# blue and green (manifests/release-backends.yaml), whose answers carry
# X-Bench-Version, measured with `benchtool rollout` on a fixed schedule.
# shellcheck shell=bash

REL="$BENCH_DIR/scenarios/manifests"
ATTACK_PATH="/?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E"
BROWSER=(-header "Accept: text/html,application/json;q=0.9,*/*;q=0.8" -header "Accept-Language: en-US,en;q=0.5"
  -header "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0")

release_up() {
  apply_tpl "$REL/release-backends.yaml"
  k -n bench-demo rollout status deploy/release-blue deploy/release-green --timeout=300s >&2 \
    || die "release backends not ready"
}

release_down() {
  k -n bench-demo delete httproute -l mxwaf-bench-release=true --ignore-not-found --wait=true >&2 || true
}

# Waits until host answers only from version (X-Bench-Version), 20 in a row.
wait_version() {
  tools_exec probe -addr "$GW_ADDR:80" -host "$1" -path / -want-header "X-Bench-Version=$2" -consecutive 20 \
    -interval 50ms -timeout 180s > /dev/null || { log "$1 never answered only from $2"; return 1; }
}

# R1 (and R6 with attacks): the one backendRef of the route switched from blue
# to green at RELEASE_SWITCH_AT seconds into a steady load, with WebSocket
# connections held across the switch.
release_switch() {
  local name="$1" attack="${2:-no}" pids=() t_switch id
  RELEASE_TARGET=release-blue apply_tpl "$REL/release-switch.yaml"
  wait_version release.example.com blue || return 1
  id="$(mid "$name")"
  ROLLOUT_EXTRA='{}'
  rollout_run "$id" "$name" steady -host release.example.com -rate "$RELEASE_RATE" \
    -duration "${RELEASE_DURATION}s" -conns 32 "${BROWSER[@]}" &
  pids+=($!)
  if [ "$attack" = yes ]; then
    rollout_run "$(mid "$name-attacks")" "$name" attacks -host release.example.com -path "$ATTACK_PATH" \
      -rate 50 -duration "${RELEASE_DURATION}s" -conns 4 -want 403 "${BROWSER[@]}" &
    pids+=($!)
  else
    tools_exec ws -addr "$GW_ADDR:80" -host release.example.com -path /ws -conns 200 -rate 100 \
      -hold "$(( RELEASE_DURATION - 3 ))s" -interval 2s > "$RUN_DIR/raw/$(mid "$name-ws").json" \
      2> "$RUN_DIR/raw/$(mid "$name-ws").log" &
    pids+=($!)
  fi
  sleep "$RELEASE_SWITCH_AT"
  t_switch="$(now_ns)"
  k -n bench-demo patch httproute release --type json \
    -p '[{"op":"replace","path":"/spec/rules/0/backendRefs/0/name","value":"release-green"}]' >&2
  for id in "${pids[@]}"; do wait "$id" || log "$name: a load exited non-zero"; done
  # The switch time joins every measurement of this case, for the summary.
  for id in "$RUN_DIR"/raw/"$(mid "$name")"*.meta.json; do
    [ -f "$id" ] || continue
    jq --arg t "$t_switch" '. + {switch_unix_nano: ($t | tonumber)}' "$id" > "$id.tmp" && mv "$id.tmp" "$id"
  done
}

scenario_release_bluegreen() { release_up; release_switch release-bluegreen; release_down; }

# R2: weights stepped; each step measured once the gateway serves it.
scenario_release_weights() {
  local step b g
  release_up
  for step in $RELEASE_WEIGHTS; do
    b="${step%%:*}" g="${step##*:}"
    W_BLUE="$b" W_GREEN="$g" apply_tpl "$REL/release-weights.yaml"
    sleep 10
    ROLLOUT_EXTRA="$(jq -cn --argjson b "$b" --argjson g "$g" '{expected: {blue: ($b / ($b + $g)), green: ($g / ($b + $g))}}')"
    rollout_run "$(mid "release-weights-$b-$g")" release-weights "$b:$g" -host weights.example.com \
      -rate "$RELEASE_RATE" -duration "$RELEASE_STEP_DURATION" -conns 32 || return 1
  done
  ROLLOUT_EXTRA=''
  release_down
}

# R3: by header. Both streams at once; any answer from the other version is a
# misroute.
scenario_release_header() {
  local p1 p2
  release_up
  apply_tpl "$REL/release-header.yaml"
  wait_version canary.example.com blue || return 1
  ROLLOUT_EXTRA='{"expected":{"green":1}}'
  rollout_run "$(mid release-header-canary)" release-header canary -host canary.example.com \
    -header "x-canary: true" -rate "$(( RELEASE_RATE / 10 ))" -duration "$RELEASE_STEP_DURATION" -conns 8 &
  p1=$!
  ROLLOUT_EXTRA='{"expected":{"blue":1}}'
  rollout_run "$(mid release-header-others)" release-header others -host canary.example.com \
    -rate "$RELEASE_RATE" -duration "$RELEASE_STEP_DURATION" -conns 32 &
  p2=$!
  wait "$p1" || true; wait "$p2" || true
  ROLLOUT_EXTRA=''
  release_down
}

# R4: canary with session affinity: 200 cookie sessions; a session answered by
# both versions is a break.
scenario_release_session() {
  release_up
  apply_tpl "$REL/release-session.yaml"
  gw_session_on || { log "$GW_ID: no session affinity policy"; release_down; return 1; }
  sleep 10
  # The policy as the gateway's controller saw it (its status, where it has one).
  if [ -n "${GW_SESSION_KIND:-}" ]; then
    k -n bench-demo get "$GW_SESSION_KIND" release-session -o json > "$RUN_DIR/raw/$(mid release-session).policy.json" 2>&1 || true
  fi
  rollout_run "$(mid release-session)" release-session cookie-affinity -host session.example.com \
    -rate "$RELEASE_RATE" -duration "$RELEASE_STEP_DURATION" -conns 32 -sessions 200 || true
  gw_session_off
  release_down
}

# R5: mirroring. The same load without and with the mirror; green's served
# count against blue's gives the share of mirrored requests that arrived.
scenario_release_mirror() {
  local b0 g0 b1 g1 b2 g2
  release_up
  apply_tpl "$REL/release-mirror-off.yaml"
  wait_version mirror.example.com blue || return 1
  b0="$(release_served blue)"; g0="$(release_served green)"
  rollout_run "$(mid release-mirror-off)" release-mirror without-mirror -host mirror.example.com \
    -rate "$RELEASE_RATE" -duration "$RELEASE_STEP_DURATION" -conns 32 || true
  apply_tpl "$REL/release-mirror.yaml"
  sleep 10
  b1="$(release_served blue)"; g1="$(release_served green)"
  rollout_run "$(mid release-mirror-on)" release-mirror with-mirror -host mirror.example.com \
    -rate "$RELEASE_RATE" -duration "$RELEASE_STEP_DURATION" -conns 32 || true
  sleep 5
  b2="$(release_served blue)"; g2="$(release_served green)"
  jq -n --arg gw "$GW_ID" --argjson b0 "$b0" --argjson g0 "$g0" --argjson b1 "$b1" --argjson g1 "$g1" \
    --argjson b2 "$b2" --argjson g2 "$g2" '{gateway: $gw, scenario: "release-mirror",
      green_during_baseline: ($g1 - $g0), blue_during_mirror: ($b2 - $b1), green_during_mirror: ($g2 - $g1),
      mirror_arrival: (if ($b2 - $b1) > 0 then (($g2 - $g1) / ($b2 - $b1)) else null end)}' \
    > "$RUN_DIR/raw/$(mid release-mirror).mirror.json"
  release_down
}

# R6: R1 with the WAF on and attacks mixed in: every attack must be blocked
# before, during and after the switch; any other answer is a miss, and its
# X-Bench-Version says which release let it through.
scenario_release_waf() {
  if [ "$GW_WAF" != yes ]; then
    jq -n --arg gw "$GW_ID" '{gateway: $gw, scenario: "release-waf", skipped: "no WAF in this comparison"}' \
      > "$RUN_DIR/raw/$GW_ID-release-waf.skipped.json"
    return 0
  fi
  release_up
  gw_waf_on || return 1
  WAF_STATE=on
  if tools_exec probe -addr "$GW_ADDR:80" -host bench.example.com -path "$ATTACK_PATH" -want 403 \
      -interval 500ms -timeout 300s > /dev/null && waf_passes_normal; then
    release_switch release-waf yes
  else
    log "$GW_ID: the WAF is not in a usable state (attack not blocked, or ordinary requests refused); release-waf not measured"
  fi
  gw_waf_off
  WAF_STATE=off
  release_down
}

# release-argo: a canary driven by Argo Rollouts with the Gateway API plugin.
# The controller is borrowed from the cluster, never installed (lib/argo.sh).
scenario_release_argo() {
  if [ "$ARGO_ROLLOUTS" != 1 ]; then
    jq -n --arg gw "$GW_ID" '{gateway: $gw, scenario: "release-argo", skipped: "ARGO_ROLLOUTS is not 1"}' \
      > "$RUN_DIR/raw/$GW_ID-release-argo.skipped.json"
    return 0
  fi
  # shellcheck source=../lib/argo.sh
  . "$BENCH_DIR/lib/argo.sh"
  argo_borrow || { argo_return; return 1; }
  argo_canary || log "$GW_ID: release-argo failed"
  argo_return
}
