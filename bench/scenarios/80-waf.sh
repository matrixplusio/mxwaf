# Scenario waf: the same small-request latency with the WAF off and on (both
# with a browser's headers, so that the rule set inspects instead of flagging
# the load tool), then the demo shop's traffic mix (demo/mix.json) with the WAF
# on: per entry, how many answers were blocks. Gateways without a WAF in this
# comparison (GW_WAF=no) are recorded as skipped.
# shellcheck shell=bash
BROWSER_HEADERS=(-H "Accept: text/html,application/json;q=0.9,*/*;q=0.8" -H "Accept-Language: en-US,en;q=0.5"
  -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0")

waf_passes_normal() {
  tools_exec probe -addr "$GW_ADDR:80" -host bench.example.com -path "/?q=hello&page=2" -want 200 \
    -consecutive 5 -interval 200ms -timeout 60s > "$RUN_DIR/raw/$(mid waf-normal-ok).probe.json"
}

waf_latency() {
  local r
  for r in $FIXED_RATES; do
    fortio_run "$(mid "waf-latency-$r")" waf latency "$r" -c "$CONNECTIONS" -t "$STEP_DURATION" \
      "${BROWSER_HEADERS[@]}" "http://bench.example.com/?q=hello&page=2" || return 1
  done
}

waf_mix() {
  local mix="$BENCH_DIR/demo/mix.json" n i name qps method path body ctype c pids=() args
  n="$(jq '.http | length' "$mix")"
  for (( i = 0; i < n; i++ )); do
    name="$(jq -r ".http[$i].name" "$mix")"
    qps="$(jq -r --argjson t "$MIX_RATE" ".http[$i].share * \$t / 100" "$mix")"
    method="$(jq -r ".http[$i].method" "$mix")"
    path="$(jq -r ".http[$i].path" "$mix")"
    body="$(jq -r ".http[$i].body // empty" "$mix")"
    ctype="$(jq -r ".http[$i].contentType // empty" "$mix")"
    c=4; awk -v q="$qps" 'BEGIN { exit !(q >= 100) }' && c=16
    args=(-c "$c" -t "$STEP_DURATION" "${BROWSER_HEADERS[@]}")
    case "$body" in
      "") [ "$method" = GET ] || die "mix: $name has no body for $method" ;;
      @LOGIN_BODY) args+=(-payload-file /payloads/login.json) ;;
      # fortio cuts payloads at 256 KiB unless told otherwise; the upload is just over.
      @UPLOAD_BODY) args+=(-payload-file /payloads/upload.bin -maxpayloadsizekb 2048) ;;
      *) args+=(-payload "$body") ;;
    esac
    [ -z "$ctype" ] || args+=(-content-type "$ctype")
    FORTIO_JOB_CPU=300m FORTIO_JOB_MEMORY=128Mi fortio_run "$(mid "mix-$name")" waf-mix "$name" "$qps" "${args[@]}" "http://shop.example.com$path" &
    pids+=($!)
  done
  qps="$(jq -r --argjson t "$MIX_RATE" '.grpc[0].share * $t / 100' "$mix")"
  GHZ_SHARED=1 ghz_run "$(mid mix-orders)" waf-mix orders "${qps%.*}" 8 "$STEP_DURATION" orders.example.com orders.proto \
    "$(jq -r '.grpc[0].call' "$mix")" "$(jq -c '.grpc[0].data' "$mix")" &
  pids+=($!)
  tools_exec ws -addr "$GW_ADDR:80" -host shop.example.com -path /ws/chat \
    -conns $(( MIX_RATE * $(jq -r '.websocket.connectionsPer1kRPS' "$mix") / 1000 )) -rate 50 \
    -hold "$STEP_DURATION" -interval 5s > "$RUN_DIR/raw/$(mid mix-chat).json" 2> "$RUN_DIR/raw/$(mid mix-chat).log" &
  pids+=($!)
  for i in "${pids[@]}"; do wait "$i" || log "waf mix: a load exited non-zero"; done
  cp "$mix" "$RUN_DIR/meta/mix.json"
}

# Which rule set is in the path, written to meta/<gateway>.crs430-probe.json.
# GET /.cursor/mcp.json is blocked by 930140, a CRS v4.30.0 paranoia-level-1
# rule (AI coding assistant files); on Coraza, a request with
# X-Mxwaf-Bench-Probe: crs430 is answered 418 only by the marker rule of
# gateways/coraza/setup.conf, so the inline directives are the ones loaded.
# A WAF that fails either is measured for its cost only: its blocks are not
# comparable with mxwaf's, and the record says so.
waf_rule_set_probe() {
  local rule=no marker=n/a
  tools_exec probe -addr "$GW_ADDR:80" -host bench.example.com -path /.cursor/mcp.json \
    -want 403 -interval 500ms -timeout 30s > "$RUN_DIR/raw/$(mid waf-crs430-rule).probe.json" && rule=yes
  if [ "${GW_CORAZA:-no}" = yes ]; then
    marker=no
    tools_exec probe -addr "$GW_ADDR:80" -host bench.example.com -path / -header X-Mxwaf-Bench-Probe=crs430 \
      -want 418 -interval 500ms -timeout 30s > "$RUN_DIR/raw/$(mid waf-crs430-marker).probe.json" && marker=yes
  fi
  jq -n --arg gw "$GW_ID" --arg rule "$rule" --arg marker "$marker" \
    '{gateway: $gw, crs430_rule_930140_blocks: $rule, inline_directives_loaded: $marker,
      blocks_comparable: ($rule == "yes" and ($marker == "yes" or $marker == "n/a"))}' \
    > "$RUN_DIR/meta/$GW_ID.crs430-probe.json"
  [ "$rule" = yes ] && [ "$marker" != no ] ||
    log "$GW_ID: CRS v4.30.0 not confirmed in the path (rule 930140: $rule, inline directives: $marker); its blocks are not comparable"
}

scenario_waf() {
  if [ "$GW_WAF" != yes ]; then
    jq -n --arg gw "$GW_ID" '{gateway: $gw, scenario: "waf", skipped: "no WAF in this comparison"}' > "$RUN_DIR/raw/$GW_ID-waf.skipped.json"
    return 0
  fi
  WAF_STATE=off
  waf_latency || return 1
  # The same mix with the WAF off: what the app itself answers (a 4xx there
  # is not the WAF's), the control for every answer with the WAF on.
  waf_mix || true
  gw_waf_on || return 1
  WAF_STATE=on
  # Blocking a textbook attack is the sign that the WAF is in the path; if it
  # never comes, the WAF measurements would mean nothing.
  if ! tools_exec probe -addr "$GW_ADDR:80" -host bench.example.com -path "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E" \
      -want 403 -interval 500ms -timeout 300s > "$RUN_DIR/raw/$(mid waf-ready).probe.json"; then
    log "$GW_ID: the WAF never blocked the test attack; skipping the WAF measurements"
    gw_waf_off
    return 1
  fi
  # A WAF that failed to load may refuse everything (Istio does, fail-closed):
  # an ordinary request must still pass, or the measurements mean nothing.
  if ! waf_passes_normal; then
    log "$GW_ID: with the WAF on, an ordinary request is refused; skipping the WAF measurements"
    gw_waf_off
    return 1
  fi
  waf_rule_set_probe
  waf_latency || true
  waf_mix || true
  gw_waf_off
  WAF_STATE=off
}
