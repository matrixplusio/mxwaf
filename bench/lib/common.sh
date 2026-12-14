# Shared functions of the benchmark runner. Sourced by bench/run.sh only.
# shellcheck shell=bash

# Every cluster call goes through k and h, which name the context, so that a
# changed current context can never point the benchmark at another cluster.
readonly BENCH_CONTEXT=docker-desktop
k() { kubectl --context "$BENCH_CONTEXT" "$@"; }
h() { helm --kube-context "$BENCH_CONTEXT" "$@"; }

die() { echo "bench: $*" >&2; exit 1; }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
now_ns() { python3 -I -c 'import time; print(time.time_ns())'; }

# The variables templates may use. envsubst is given this list, so that a
# "$" anywhere else in a manifest is left alone.
RENDER_VARS='${GW_NAME} ${GW_NS} ${GW_CLASS} ${GW_INFRA} ${BENCH_IMAGE} ${FORTIO_IMAGE} ${GHZ_IMAGE}
${DATAPLANE_CPU} ${DATAPLANE_MEMORY} ${WORKERS} ${LOAD_CPU} ${LOAD_MEMORY} ${BACKEND_CPU} ${BACKEND_MEMORY}
${DEMO_CPU} ${DEMO_MEMORY} ${CORAZA_WASM_IMAGE} ${ROUTE_NAME} ${ROUTE_HOST} ${MXWAF_NAMESPACE}
${TOOLS_CPU} ${TOOLS_MEMORY} ${JOB_NAME} ${JOB_IMAGE} ${JOB_CPU} ${JOB_MEMORY} ${JOB_COMMAND_JSON} ${JOB_ARGS_JSON} ${RELEASE_CPU} ${RELEASE_MEMORY} ${RELEASE_TARGET} ${W_BLUE} ${W_GREEN} ${ARGO_VERSION_ARG} ${ARGO_SA} ${ARGO_NS}'
export PROFILE NODE_BUDGET_CPU
export GW_NAME GW_NS GW_CLASS GW_INFRA BENCH_IMAGE FORTIO_IMAGE GHZ_IMAGE DATAPLANE_CPU DATAPLANE_MEMORY WORKERS \
  LOAD_CPU LOAD_MEMORY BACKEND_CPU BACKEND_MEMORY DEMO_CPU DEMO_MEMORY CORAZA_WASM_IMAGE \
  ROUTE_NAME ROUTE_HOST MXWAF_NAMESPACE TOOLS_CPU TOOLS_MEMORY RELEASE_CPU RELEASE_MEMORY RELEASE_TARGET W_BLUE W_GREEN ARGO_VERSION_ARG ARGO_SA ARGO_NS

render() { envsubst "$RENDER_VARS" < "$1"; }
apply_tpl() { render "$1" | k apply -f - >&2; }
delete_tpl() { render "$1" | k delete --ignore-not-found --wait=true -f - >&2; }
# Server-side, under one field manager: an object applied this way drops the
# fields a later apply of the same manager leaves out (the Coraza plugin of the
# APISIX GatewayProxy when the WAF goes off), and nothing is copied into the
# last-applied annotation, which could not hold the inlined rule set.
apply_tpl_ssa() { render "$1" | k apply --server-side --force-conflicts --field-manager=mxwaf-bench -f - >&2; }

# --- Coraza runs CRS v4.30.0 like mxwaf, inlined into its manifest (about
# 1 MB) by gateways/coraza/crs430.py, after its checks pass; their summary
# goes into the run's meta.
CRS_DIR="${MXWAF_CRS_DIR:-$BENCH_DIR/../third_party/coreruleset}"
apply_coraza_tpl() {
  local gen="$BENCH_DIR/gateways/coraza/crs430.py"
  python3 -I "$gen" selftest >&2 || return 1
  python3 -I "$gen" check "$CRS_DIR" > "$RUN_DIR/meta/$GW_ID.crs430.txt" || return 1
  render "$1" | python3 -I "$gen" inject "$CRS_DIR" "$BENCH_DIR/gateways/coraza/setup.conf" |
    k apply --server-side --force-conflicts --field-manager=mxwaf-bench -f - >&2
}

# --- Cluster-wide state: taken before a gateway is installed and after it is
# removed; any difference fails the run. The Gateway API CRDs are compared by
# name, bundle version, channel and generation, so an in-place replacement
# under the same names is caught too.
gwapi_fingerprint() {
  k get crd -o json | jq -r '.items[]
    | select(.spec.group == "gateway.networking.k8s.io" or .spec.group == "gateway.networking.x-k8s.io")
    | "gwapi \(.metadata.name) \(.metadata.annotations["gateway.networking.k8s.io/bundle-version"] // "-") \(.metadata.annotations["gateway.networking.k8s.io/channel"] // "-") gen=\(.metadata.generation)"'
}

snapshot() {
  local out="$1" kind
  : > "$out.tmp"
  for kind in crd validatingwebhookconfigurations mutatingwebhookconfigurations \
      validatingadmissionpolicies validatingadmissionpolicybindings clusterroles clusterrolebindings \
      gatewayclasses ingressclasses; do
    k get "$kind" -o name >> "$out.tmp" || die "cannot list $kind"
  done
  gwapi_fingerprint >> "$out.tmp" || die "cannot read the Gateway API CRDs"
  LC_ALL=C sort "$out.tmp" > "$out" && rm -f "$out.tmp"
}

compare_snapshots() {
  if ! diff -u "$1" "$2" > "$3"; then
    die "cluster-wide objects differ after $GW_ID (see $3)"
  fi
  rm -f "$3"
}

# The cluster must have Gateway API v1.6.3, standard channel, before anything.
preflight() {
  k config get-contexts "$BENCH_CONTEXT" >/dev/null 2>&1 || die "no kube context $BENCH_CONTEXT"
  local fp bad
  fp="$(gwapi_fingerprint)" || die "cannot read CRDs"
  printf '%s\n' "$fp" | grep -q ' httproutes.gateway.networking.k8s.io ' || die "Gateway API CRDs are not installed"
  bad="$(printf '%s\n' "$fp" | awk '$3 != "v1.6.3" || $4 != "standard"')"
  [ -z "$bad" ] || die "Gateway API CRDs are not v1.6.3 standard: $bad"
}

# Every tag in gateways/images.lock that this run pulls must still point at its
# digest. Arguments: the run's gateways. An image is skipped only when its
# "used by" column names none of them; a missing column means every run checks
# it, so a line added without one cannot slip through.
images_verify() {
  local ref want users got g need
  while read -r ref want users; do
    case "$ref" in ''|'#'*) continue ;; esac
    need=no
    case ",${users:-all}," in *,all,*) need=yes ;; esac
    for g in "$@"; do
      case ",$users," in *",$g,"*) need=yes ;; esac
    done
    [ "$need" = yes ] || continue
    got="$(docker buildx imagetools inspect "$ref" 2>/dev/null | awk '/^Digest:/{print $2; exit}')"
    [ "$got" = "$want" ] || die "image $ref is $got, images.lock says $want"
  done < "$BENCH_DIR/gateways/images.lock"
}

# Fails if a rendered manifest would create or replace anything of Gateway API.
guard_manifest() { python3 -I "$BENCH_DIR/lib/manifests.py" check "$1" || die "refusing $1"; }

# --- Charts: pulled into the output directory at the pinned version, their
# digest checked against gateways/charts.lock (or recorded there on first use).
chart_pull() {
  local name="$1" ref="$2" version="$3" repo="${4:-}" dir="$RUN_DIR/charts/$1" tgz sum want
  mkdir -p "$dir"
  if [ -n "$repo" ]; then
    helm pull "$ref" --repo "$repo" --version "$version" -d "$dir" >&2 || die "cannot pull $name"
  else
    helm pull "$ref" --version "$version" -d "$dir" >&2 || die "cannot pull $name"
  fi
  tgz="$(ls "$dir"/*.tgz)"
  sum="$(shasum -a 256 "$tgz" | awk '{print $1}')"
  want="$(awk -v n="$name" -v v="$version" '$1 == n && $2 == v {print $3}' "$BENCH_DIR/gateways/charts.lock")"
  if [ -z "$want" ] || [ "$want" = "-" ]; then
    log "chart $name $version is not pinned yet: sha256 $sum (add it to gateways/charts.lock)"
  elif [ "$want" != "$sum" ]; then
    die "chart $name $version has sha256 $sum, charts.lock says $want"
  fi
  printf '%s %s %s\n' "$name" "$version" "$sum" >> "$RUN_DIR/meta/charts.txt"
  printf '%s\n' "$tgz"
}

# helm install with CRDs skipped, after checking what it would render.
# Usage: helm_guarded RELEASE CHART_TGZ NAMESPACE [helm args...]
helm_guarded() {
  local rel="$1" chart="$2" ns="$3"; shift 3
  h template "$rel" "$chart" -n "$ns" "$@" > "$RUN_DIR/rendered/$rel.yaml" || die "cannot render $rel"
  guard_manifest "$RUN_DIR/rendered/$rel.yaml"
  # Kept for the record: what the chart's crds/ would have installed.
  helm show crds "$chart" > "$RUN_DIR/rendered/$rel.skipped-crds.yaml" 2>/dev/null || true
  # HELM_NO_WAIT=1 when the workload only becomes ready once something
  # installed after it configures it (APISIX standalone waits for its controller).
  local wait=(--wait --timeout 10m)
  [ "${HELM_NO_WAIT:-0}" = 1 ] && wait=()
  h install "$rel" "$chart" -n "$ns" --create-namespace --skip-crds ${wait[@]+"${wait[@]}"} "$@" >&2 \
    || die "helm install $rel failed"
}

# The vendor's own CRDs, applied from a rendered file after the same check;
# their names are kept so that exactly these are removed afterwards.
vendor_crds_apply() {
  local src="$1" crds="$RUN_DIR/rendered/$GW_ID.vendor-crds.yaml"
  python3 -I "$BENCH_DIR/lib/manifests.py" crds "$src" "$crds" || die "refusing vendor CRDs of $GW_ID"
  python3 -I "$BENCH_DIR/lib/manifests.py" crd-names "$crds" > "$RUN_DIR/meta/$GW_ID.vendor-crds.txt"
  [ -s "$RUN_DIR/meta/$GW_ID.vendor-crds.txt" ] || die "no vendor CRDs found for $GW_ID in $src"
  k apply --server-side --force-conflicts=false -f "$crds" >&2 || die "cannot apply vendor CRDs of $GW_ID"
  k wait --for=condition=Established --timeout=120s -f "$crds" >&2 || die "vendor CRDs not established"
}

vendor_crds_delete() {
  local f="$RUN_DIR/meta/$GW_ID.vendor-crds.txt" n
  [ -f "$f" ] || return 0
  while IFS= read -r n; do
    case "$n" in
      *.gateway.networking.k8s.io|*.gateway.networking.x-k8s.io) die "will not delete $n" ;;
    esac
    k delete crd "$n" --ignore-not-found --wait=true >&2
  done < "$f"
}

# --- Stats: CPU and memory of the data-plane Pods from the kubelet's summary
# API (no metrics-server needed). Prints "cpu_ns mem_bytes" summed over Pods.
dataplane_stats() {
  local node pods
  node="$(k get nodes -o jsonpath='{.items[0].metadata.name}')" || return 1
  pods="$(gw_dataplane_pods | jq -R . | jq -s .)" || return 1
  k get --raw "/api/v1/nodes/$node/proxy/stats/summary" | jq -r --argjson pods "$pods" '
    [.pods[] | select(("\(.podRef.namespace)/\(.podRef.name)") as $p | $pods | index($p))]
    | "\(map(.cpu.usageCoreNanoSeconds // 0) | add // 0) \(map(.memory.workingSetBytes // 0) | add // 0)"'
}

# --- Gateway address: status.addresses, else the implementation's Service.
gw_addr() {
  local a
  a="$(k -n "$GW_NS" get gateway "$GW_NAME" -o jsonpath='{.status.addresses[0].value}')"
  if [ -z "$a" ] && declare -F gw_service_addr >/dev/null; then a="$(gw_service_addr)"; fi
  [ -n "$a" ] || die "no address for $GW_NS/$GW_NAME"
  printf '%s\n' "$a"
}

wait_gateway() {
  k -n "$GW_NS" wait --for=condition=Programmed --timeout=300s "gateway/$GW_NAME" >&2 \
    || die "$GW_NS/$GW_NAME not Programmed"
}

# Waits until host answers want on the gateway, from inside the cluster.
wait_route() {
  local host="$1" path="${2:-/}" want="${3:-200}"
  tools_exec probe -addr "$GW_ADDR:80" -host "$host" -path "$path" -want "$want" -interval 200ms -timeout 180s \
    > /dev/null || die "$host$path never answered $want"
}

# A measurement id: gateway, WAF state, name.
mid() { printf '%s-%s-%s' "$GW_ID" "${WAF_STATE:-off}" "$1"; }

# --- Load. Each measurement writes raw/<id>.json (the tool's own output) and
# raw/<id>.meta.json (what was asked, plus the data plane's CPU and memory).
# job_exec IMAGE CPU MEMORY COMMAND_JSON ARG...: runs one tool as a Job in
# bench-load (manifests/tool-job.yaml), prints the result JSON it logged on
# stdout and the rest of its log on stderr; the exit status says whether the
# Job succeeded. Not `kubectl exec`: on some local clusters the kubelet's
# streaming endpoint fails, and a Job gives each run a fresh process.
job_exec() {
  local image="$1" cpu="$2" mem="$3" command="$4"; shift 4
  local tmp status=1 pod i phase
  tmp="$(mktemp "$RUN_DIR/rendered/job.XXXXXX")"
  JOB_NAME="bj-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')" JOB_IMAGE="$image" JOB_CPU="$cpu" JOB_MEMORY="$mem" \
    JOB_COMMAND_JSON="$command" JOB_ARGS_JSON="$(jq -cn '$ARGS.positional' --args -- "$@")" \
    bash -c 'envsubst "$1" < "$2"' _ "$RENDER_VARS" "$BENCH_DIR/scenarios/manifests/tool-job.yaml" > "$tmp.yaml"
  JOB_NAME="$(awk '/^  name: /{print $2; exit}' "$tmp.yaml")"
  k apply -f "$tmp.yaml" > /dev/null || { rm -f "$tmp" "$tmp.yaml"; return 1; }
  for (( i = 0; i < 1800; i++ )); do
    phase="$(k -n bench-load get job "$JOB_NAME" -o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null)"
    case "$phase" in 1/*) status=0; break ;; */1) status=1; break ;; esac
    sleep 1
  done
  pod="$(k -n bench-load get pods -l "job-name=$JOB_NAME" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)"
  [ -n "$pod" ] && k -n bench-load logs "$pod" > "$tmp" 2>&1
  k -n bench-load delete job "$JOB_NAME" --wait=false --cascade=background > /dev/null 2>&1 || true
  python3 -I "$BENCH_DIR/lib/jsonblock.py" "$tmp" || status=1
  cat "$tmp" >&2
  rm -f "$tmp" "$tmp.yaml"
  return "$status"
}

# benchtool, as tools_exec ARG...: TOOLS_JOB_CPU / TOOLS_JOB_MEMORY override
# the default share for loads that need more (WebSocket, release load).
tools_exec() {
  job_exec "$BENCH_IMAGE" "${TOOLS_JOB_CPU:-$TOOLS_CPU}" "${TOOLS_JOB_MEMORY:-$TOOLS_MEMORY}" \
    '["/usr/local/bin/benchtool"]' "$@"
}

write_meta() {
  local id="$1" tool="$2" scenario="$3" case="$4" target="$5" s0="$6" s1="$7" t0="$8" t1="$9"
  jq -n --arg gw "$GW_ID" --arg waf "${WAF_STATE:-off}" --arg tool "$tool" --arg scenario "$scenario" \
    --arg case "$case" --arg target "$target" --arg s0 "$s0" --arg s1 "$s1" --arg t0 "$t0" --arg t1 "$t1" '
    ($s0 | split(" ")) as $a | ($s1 | split(" ")) as $b |
    { gateway: $gw, waf: $waf, tool: $tool, scenario: $scenario, case: $case, target_rps: ($target | tonumber? // null),
      wall_ns: (($t1|tonumber) - ($t0|tonumber)),
      dataplane_cpu_cores: (if ($a|length) == 2 and ($b|length) == 2
        then ((($b[0]|tonumber) - ($a[0]|tonumber)) / (($t1|tonumber) - ($t0|tonumber))) else null end),
      dataplane_mem_bytes_end: (if ($b|length) == 2 then ($b[1]|tonumber) else null end) }' \
    > "$RUN_DIR/raw/$id.meta.json"
}

# fortio_run ID SCENARIO CASE QPS [fortio load flags...] URL
# Fixed rate (-uniform -nocatchup): fortio does not catch up after a stall,
# and the run is marked invalid by the summary when the achieved rate falls
# short of the target (a closed loop throttled by the gateway). Errors on the
# first requests do not abort the run (-allow-initial-errors): attacks are
# meant to be refused, and a refused normal request is a result. Histogram
# buckets of 0.1 ms (-r): fortio's default 1 ms would round sub-millisecond
# percentiles to the bucket. It takes the
# load share (LOAD_CPU) unless FORTIO_JOB_CPU says less (the WAF mix runs
# many at once).
fortio_run() {
  local id="$1" scenario="$2" case="$3" qps="$4"; shift 4
  local s0 s1 t0 t1
  s0="$(dataplane_stats || true)"; t0="$(now_ns)"
  job_exec "$FORTIO_IMAGE" "${FORTIO_JOB_CPU:-$LOAD_CPU}" "${FORTIO_JOB_MEMORY:-$LOAD_MEMORY}" '["fortio"]' \
    load -json - -allow-initial-errors -qps "$qps" -uniform -nocatchup -p "50,90,99,99.9" -r 0.0001 -resolve "$GW_ADDR" -cacert /ca/ca.crt \
    -loglevel Warning "$@" > "$RUN_DIR/raw/$id.json" 2> "$RUN_DIR/raw/$id.log" \
    || log "fortio $id exited non-zero (see raw/$id.log)"
  t1="$(now_ns)"; s1="$(dataplane_stats || true)"
  jq -e . "$RUN_DIR/raw/$id.json" >/dev/null 2>&1 || { log "fortio $id wrote no JSON"; return 1; }
  write_meta "$id" fortio "$scenario" "$case" "$qps" "$s0" "$s1" "$t0" "$t1"
}

# ghz_run ID SCENARIO CASE RPS CONCURRENCY DURATION AUTHORITY PROTO CALL DATA_JSON
# Unary gRPC at a fixed rate with `benchtool grpc` (the name stays from when
# ghz did this: ghz's report lists every request and outgrew the Pod log).
# DATA_JSON is the request in protobuf's JSON form, a quoted base64 string;
# CONCURRENCY and PROTO are kept for the callers and not needed. The load
# share on its own; GHZ_SHARED=1 (the WAF mix, beside fortio) a small one.
ghz_run() {
  local id="$1" scenario="$2" case="$3" rps="$4" dur="$6" authority="$7" call="$9" data="${10}"
  local s0 s1 t0 t1 cpu="$LOAD_CPU" mem="$LOAD_MEMORY"
  if [ "${GHZ_SHARED:-0}" = 1 ]; then cpu="$GHZ_MIX_CPU" mem="$GHZ_MIX_MEMORY"; fi
  data="${data#\"}"; data="${data%\"}"
  s0="$(dataplane_stats || true)"; t0="$(now_ns)"
  TOOLS_JOB_CPU="$cpu" TOOLS_JOB_MEMORY="$mem" tools_exec grpc -addr "$GW_ADDR:443" -authority "$authority" \
    -cacert /ca/ca.crt -method "/$call" -data "$data" -rate "$rps" -duration "$dur" -conns "$GRPC_CONNECTIONS" \
    > "$RUN_DIR/raw/$id.json" 2> "$RUN_DIR/raw/$id.log" || log "grpc $id exited non-zero (see raw/$id.log)"
  t1="$(now_ns)"; s1="$(dataplane_stats || true)"
  jq -e . "$RUN_DIR/raw/$id.json" >/dev/null 2>&1 || { log "grpc $id wrote no JSON"; return 1; }
  write_meta "$id" benchtool-grpc "$scenario" "$case" "$rps" "$s0" "$s1" "$t0" "$t1"
}

# Highest fixed rate whose p99 stays within P99_BOUND_MS with < 0.1% errors.
# Usage: max_rate ID_PREFIX SCENARIO START [fortio flags...] URL
max_rate() {
  local prefix="$1" scenario="$2" qps="$3"; shift 3
  local best=0 id p99 ok
  while [ "$qps" -le "$MAX_RATE_CEILING" ]; do
    id="$prefix-$qps"
    fortio_run "$id" "$scenario" "max-rate" "$qps" -c "$CONNECTIONS" -t "$STEP_DURATION" "$@" || break
    p99="$(jq -r '[.DurationHistogram.Percentiles[] | select(.Percentile == 99) | .Value][0] * 1000' "$RUN_DIR/raw/$id.json")"
    ok="$(jq -r --argjson q "$qps" --argjson b "$P99_BOUND_MS" '
      ((.RetCodes["200"] // 0) / ([.DurationHistogram.Count, 1] | max)) as $okr
      | ([.DurationHistogram.Percentiles[] | select(.Percentile == 99) | .Value][0] * 1000) as $p99
      | if $okr >= 0.999 and $p99 <= $b and .ActualQPS >= 0.98 * $q then "yes" else "no" end' "$RUN_DIR/raw/$id.json")"
    log "$id p99=${p99}ms within=$ok"
    [ "$ok" = yes ] || break
    best="$qps"
    qps=$(( qps * 3 / 2 ))
  done
  jq -n --arg gw "$GW_ID" --arg waf "${WAF_STATE:-off}" --arg s "$scenario" --argjson best "$best" --argjson bound "$P99_BOUND_MS" \
    '{gateway: $gw, waf: $waf, scenario: $s, max_rps_within_p99: $best, p99_bound_ms: $bound}' > "$RUN_DIR/raw/$prefix.max.json"
}

# rollout_run ID SCENARIO CASE [benchtool rollout flags...]: answers counted
# per version (X-Bench-Version) on a fixed schedule. Extra fields for the
# meta file can be given in ROLLOUT_EXTRA (a JSON object).
rollout_run() {
  local id="$1" scenario="$2" case="$3"; shift 3
  local s0 s1 t0 t1
  s0="$(dataplane_stats || true)"; t0="$(now_ns)"
  TOOLS_JOB_CPU="${ROLLOUT_CPU:-2}" TOOLS_JOB_MEMORY=1Gi \
    tools_exec rollout -addr "$GW_ADDR:80" "$@" > "$RUN_DIR/raw/$id.json" 2> "$RUN_DIR/raw/$id.log" \
    || log "rollout $id exited non-zero (see raw/$id.log)"
  t1="$(now_ns)"; s1="$(dataplane_stats || true)"
  jq -e . "$RUN_DIR/raw/$id.json" >/dev/null 2>&1 || { log "rollout $id wrote no JSON"; return 1; }
  write_meta "$id" benchtool-rollout "$scenario" "$case" "" "$s0" "$s1" "$t0" "$t1"
  if [ -n "${ROLLOUT_EXTRA:-}" ]; then
    jq --argjson x "$ROLLOUT_EXTRA" '. + $x' "$RUN_DIR/raw/$id.meta.json" > "$RUN_DIR/raw/$id.meta.tmp" \
      && mv "$RUN_DIR/raw/$id.meta.tmp" "$RUN_DIR/raw/$id.meta.json"
  fi
}

# Requests a release Service's Pod has served (its stats port, inside the cluster).
release_served() {
  tools_exec fetch -url "http://release-$1.bench-demo.svc.cluster.local:8081/stats" | jq -r .served
}

# Requests of every running or pending Pod on the node, in CPUs.
node_requests_cpu() {
  k get pods -A --field-selector=status.phase!=Succeeded,status.phase!=Failed -o json | jq '
    def cpu: if . == null then 0 elif endswith("m") then (.[:-1] | tonumber) / 1000 else tonumber end;
    [.items[].spec.containers[].resources.requests.cpu | cpu] | add // 0'
}

# Fails when what is requested now, plus the load Job about to run (which is
# not running yet), passes NODE_BUDGET_CPU.
node_budget_check() {
  local now planned
  now="$(node_requests_cpu)" || die "cannot read the node's requests"
  planned="$(jq -n --argjson now "$now" --arg load "$1" '$now + ($load | if endswith("m") then (.[:-1] | tonumber) / 1000 else tonumber end)')"
  log "node CPU requests: $now now, $planned with the load side (budget $NODE_BUDGET_CPU)"
  jq -en --argjson p "$planned" --argjson b "$NODE_BUDGET_CPU" '$p <= $b' > /dev/null \
    || die "node CPU requests would be $planned, over the budget $NODE_BUDGET_CPU"
}

# The machine's load before a scenario: the node's CPU use and its busiest
# Pods (kubelet summary), the containers' CPU as Docker sees it, and the host's
# load average and CPU line. Written to $1; never fails the run.
machine_load() {
  local node
  node="$(k get nodes -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)"
  {
    k get --raw "/api/v1/nodes/$node/proxy/stats/summary" 2>/dev/null | jq -c '{
      node_cpu_cores: ((.node.cpu.usageNanoCores // 0) / 1e9),
      node_memory_working_set_bytes: (.node.memory.workingSetBytes // 0),
      top_pods: ([.pods[] | {pod: "\(.podRef.namespace)/\(.podRef.name)", cpu_cores: ((.cpu.usageNanoCores // 0) / 1e9)}]
        | sort_by(-.cpu_cores) | .[:8])}' || echo '{}'
    docker stats --no-stream --format '{{.CPUPerc}}' 2>/dev/null | tr -d '%' \
      | awk '{s += $1} END {printf "{\"docker_containers_cpu_percent_sum\": %.2f, \"docker_containers\": %d}\n", s, NR}' || echo '{}'
    jq -cn --arg l "$(sysctl -n vm.loadavg 2>/dev/null)" --arg c "$(top -l 1 2>/dev/null | head -12 | grep 'CPU usage')" \
      --arg r "$(node_requests_cpu 2>/dev/null)" '{host_loadavg: $l, host_cpu: $c, node_cpu_requests: ($r | tonumber? // null)}'
    [ -f "$1.mem" ] && cat "$1.mem"
  } | jq -s --arg t "$(date '+%Y-%m-%dT%H:%M:%S%z')" 'add + {at: $t}' > "$1.tmp" 2>/dev/null && mv "$1.tmp" "$1" || true
  rm -f "$1.mem" "$1.tmp"
}

# The host's available memory and swap in use, in MB, as "available swap_used".
# Available is vm_stat's free + inactive + speculative pages: macOS keeps
# "free" near zero by caching, so free pages alone report a shortage that is
# not there (they paused runs for an hour while 15 GB was reclaimable).
host_memory_mb() {
  local avail used
  avail="$(vm_stat 2>/dev/null | awk '
    /page size of/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/) ps = $i }
    /^Pages free:/ { f = $3 } /^Pages inactive:/ { n = $3 } /^Pages speculative:/ { s = $3 }
    END { gsub(/\./, "", f); gsub(/\./, "", n); gsub(/\./, "", s); printf "%d", (f + n + s) * ps / 1048576 }')"
  used="$(sysctl -n vm.swapusage 2>/dev/null | sed -nE 's/.*used = ([0-9.]+)M.*/\1/p' | awk '{ printf "%d", $1 }')"
  printf '%s %s\n' "${avail:-0}" "${used:-0}"
}

# mem_gate FILE: waits while memory is short (config.env), and writes what it
# saw and how long it waited to FILE.
mem_gate() {
  local out="$1" waited=0 unused used first
  read -r unused used < <(host_memory_mb)
  first="$unused $used"
  while [ "$unused" -lt "$MEM_MIN_UNUSED_MB" ] || [ "$used" -gt "$MEM_MAX_SWAP_MB" ]; do
    [ "$waited" -ge "$MEM_WAIT_MAX_S" ] && die "memory still short after ${waited}s (available ${unused} MB, swap ${used} MB); not measuring"
    [ "$waited" = 0 ] && log "memory short (available ${unused} MB, swap ${used} MB); pausing"
    sleep 60; waited=$(( waited + 60 ))
    read -r unused used < <(host_memory_mb)
  done
  [ "$waited" -gt 0 ] && log "memory: available ${unused} MB, swap ${used} MB after a ${waited}s pause"
  jq -n --arg first "$first" --argjson unused "$unused" --argjson used "$used" --argjson waited "$waited" \
    '{memory_before_pause: $first, host_available_mb: $unused, host_swap_used_mb: $used, paused_s: $waited,
      memory_gate: "free+inactive+speculative (from 2026-11-05 06:30)"}' > "$out" || true
}

# Some controllers make GatewayClasses themselves (istiod makes istio and
# istio-remote), which their charts do not remove. After an uninstall, those
# whose controllerName starts with GW_CLASS_CONTROLLER_PREFIX and that the
# snapshot before the install did not have are deleted; a Gateway still
# naming one stops the run instead.
cleanup_controller_classes() {
  [ -n "${GW_CLASS_CONTROLLER_PREFIX:-}" ] || return 0
  local before="$RUN_DIR/meta/$GW_ID.before" name used
  k get gatewayclasses -o json | jq -r --arg p "$GW_CLASS_CONTROLLER_PREFIX" \
    '.items[] | select(.spec.controllerName | startswith($p)) | .metadata.name' | while IFS= read -r name; do
    grep -qx "gatewayclass.gateway.networking.k8s.io/$name" "$before" && continue
    used="$(k get gateways -A -o json | jq --arg c "$name" '[.items[] | select(.spec.gatewayClassName == $c)] | length')"
    [ "$used" = 0 ] || die "GatewayClass $name, made by $GW_ID's controller, is still used by $used Gateway(s)"
    log "removing GatewayClass $name, made by $GW_ID's controller"
    k delete gatewayclass "$name" --ignore-not-found >&2
  done
}
