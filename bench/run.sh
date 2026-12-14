#!/usr/bin/env bash
# Multi-gateway benchmark runner. See bench/README.md.
#
#   bench/run.sh [-g mxwaf,istio,...|all] [-s http1,https,...|all] [-o DIR] [-k]
#
#   -g  gateways (directories under bench/gateways), default all; "none"
#       runs only the load generator's ceiling
#   -s  scenarios (bench/scenarios/*.sh), default all; "release" is the release group
#   -o  output directory, default $MXWAF_BENCH_OUT or ~/.local/share/mxwaf-bench;
#       it must be outside the repository. A timestamped run directory is made in it.
#   -p  profile: low (default; all scenarios, data plane 1 core / 1 worker,
#       load 4 cores) or normal (core scenarios, data plane 2 cores / 2 workers,
#       load 7 cores; the demo and the release backends are not deployed)
#   -k  keep bench-demo and bench-load at the end
#   -C  skip measuring the load generator's own ceiling (fortio straight at
#       the backend), which otherwise runs first
#
# Installs one gateway at a time in namespace bench-<name>, measures it, removes
# it, and fails if any cluster-wide object (CRDs, webhooks, admission policies,
# ClusterRoles, bindings, GatewayClasses, IngressClasses) differs from before.
# Every kubectl and helm call names the context docker-desktop.
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$BENCH_DIR/.." && pwd)"
export BENCH_DIR ROOT

ALL_GATEWAYS="mxwaf istio envoy-gateway apisix kong"
RELEASE_SCENARIOS="release-bluegreen release-weights release-header release-session release-mirror release-waf release-argo"
ALL_SCENARIOS="http1 https h2-grpc bodies websocket routes config-change waf resources $RELEASE_SCENARIOS"
gateways="all" scenarios="all" keep=no ceiling=yes
out="${MXWAF_BENCH_OUT:-${XDG_DATA_HOME:-$HOME/.local/share}/mxwaf-bench}"
while getopts "g:s:o:p:kCh" opt; do
  case "$opt" in
    g) gateways="$OPTARG" ;;
    s) scenarios="$OPTARG" ;;
    o) out="$OPTARG" ;;
    k) keep=yes ;;
    p) PROFILE="$OPTARG" ;;
    C) ceiling=no ;;
    *) sed -n '2,15p' "$0"; exit 2 ;;
  esac
done
[ "$gateways" = all ] && gateways="$ALL_GATEWAYS"
[ "$gateways" = none ] && gateways=""
CORE_SCENARIOS="http1 https h2-grpc bodies resources"
if [ "$scenarios" = all ]; then
  if [ "${PROFILE:-low}" = normal ]; then scenarios="$CORE_SCENARIOS"; else scenarios="$ALL_SCENARIOS"; fi
fi
gateways="${gateways//,/ }" scenarios="${scenarios//,/ }"
expanded=""
for s in $scenarios; do
  if [ "$s" = release ]; then expanded="$expanded $RELEASE_SCENARIOS"; else expanded="$expanded $s"; fi
done
scenarios="$expanded"

# Names are checked against the fixed lists before they become paths or
# function names.
for g in $gateways; do
  case " $ALL_GATEWAYS " in *" $g "*) ;; *) echo "bench: unknown gateway $g" >&2; exit 2 ;; esac
done
for s in $scenarios; do
  case " $ALL_SCENARIOS " in *" $s "*) ;; *) echo "bench: unknown scenario $s" >&2; exit 2 ;; esac
done

for tool in kubectl helm jq envsubst python3 openssl shasum docker; do
  command -v "$tool" >/dev/null || { echo "bench: $tool is not installed" >&2; exit 1; }
done

export PROFILE="${PROFILE:-low}"
# shellcheck source=scenarios/config.env
. "$BENCH_DIR/scenarios/config.env"
if [ "$PROFILE" = normal ]; then
  for s in $scenarios; do
    case " $CORE_SCENARIOS " in *" $s "*) ;; *) echo "bench: $s is not a core scenario; the normal profile runs only: $CORE_SCENARIOS" >&2; exit 2 ;; esac
  done
fi
# shellcheck source=lib/common.sh
. "$BENCH_DIR/lib/common.sh"
for f in "$BENCH_DIR"/scenarios/[0-9]*.sh; do
  # shellcheck source=/dev/null
  . "$f"
done

# Checked before anything is created, on the resolved path (symbolic links
# included), so that results never land in the working tree.
realpath_py() { python3 -I -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"; }
out="$(realpath_py "$out")"
case "$out/" in "$(realpath_py "$ROOT")/"*) die "the output directory must be outside the repository" ;; esac
mkdir -p "$out"
suffix="$PROFILE"
[ "${TUNED:-0}" != 1 ] || suffix="$PROFILE-tuned"
[ "${RUN_WAF:-off}" != on ] || suffix="$suffix-wafon"
RUN_DIR="$out/$(date +%Y%m%d-%H%M%S)-$suffix"
mkdir -p "$RUN_DIR"/{raw,meta,rendered,charts,secrets}
chmod 700 "$RUN_DIR/secrets"
export RUN_DIR
log "results in $RUN_DIR"

preflight
images_verify $gateways
{ k version -o json 2>/dev/null | jq -c '{server: .serverVersion.gitVersion}'; k get nodes -o json | jq -c '[.items[] | {cpu: .status.capacity.cpu, memory: .status.capacity.memory}]'; } \
  > "$RUN_DIR/meta/cluster.txt" || true
printf '%s\n' "$gateways" > "$RUN_DIR/meta/gateways.txt"
printf '%s\n' "$PROFILE" > "$RUN_DIR/meta/profile.txt"
# A free-text note on deviations from the profile, kept with the results.
[ -z "${BENCH_NOTE:-}" ] || printf '%s\n' "$BENCH_NOTE" > "$RUN_DIR/meta/note.txt"
git -C "$ROOT" rev-parse HEAD > "$RUN_DIR/meta/commit.txt" 2>/dev/null || true

# --- Shared objects: namespaces, the run's test CA and certificate, the demo
# account, and the upstreams and load Pods.
setup_shared() {
  local s="$RUN_DIR/secrets"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=bench test CA" \
    -keyout "$s/ca.key" -out "$s/ca.crt" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=bench.example.com" \
    -keyout "$s/tls.key" -out "$s/tls.csr" 2>/dev/null
  printf 'subjectAltName=DNS:*.example.com,DNS:example.com\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$s/ext.cnf"
  openssl x509 -req -in "$s/tls.csr" -CA "$s/ca.crt" -CAkey "$s/ca.key" -CAcreateserial -days 2 \
    -extfile "$s/ext.cnf" -out "$s/tls.crt" 2>/dev/null
  # A fresh password per run; it exists only in this directory and the Secret.
  openssl rand -hex 16 | tr -d "\n" > "$s/demo-password"
  jq -cn --rawfile p "$s/demo-password" '{username: "demo", password: ($p | rtrimstr("\n"))}' > "$s/login.json"
  python3 -I -c '
import sys
part = b"x" * (256 << 10)
body = (b"--benchboundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n"
        b"Content-Type: application/octet-stream\r\n\r\n" + part + b"\r\n--benchboundary--\r\n")
open(sys.argv[1], "wb").write(body)' "$s/upload.bin"

  apply_tpl "$BENCH_DIR/scenarios/manifests/namespaces.yaml"
  k -n bench-load create configmap bench-ca --from-file=ca.crt="$s/ca.crt" --dry-run=client -o yaml | k apply --server-side -f - >&2
  k -n bench-load create configmap bench-protos --from-file=echo.proto="$BENCH_DIR/backend/echo.proto" \
    --from-file=orders.proto="$BENCH_DIR/demo/orders.proto" --dry-run=client -o yaml | k apply --server-side -f - >&2
  k -n bench-load create secret generic bench-payloads --from-file=login.json="$s/login.json" \
    --from-file=upload.bin="$s/upload.bin" --dry-run=client -o yaml | k apply --server-side -f - >&2
  k -n bench-demo create secret generic demo-credentials --from-literal=user=demo \
    --from-file=password="$s/demo-password" --dry-run=client -o yaml | k apply --server-side -f - >&2
  apply_tpl "$BENCH_DIR/scenarios/manifests/backend.yaml"
  # The normal profile runs the core scenarios only: no demo, no releases,
  # so that their CPU goes to the load side.
  if [ "$PROFILE" = low ]; then apply_tpl "$BENCH_DIR/scenarios/manifests/demo.yaml"; fi
  if [ "$PROFILE" = low ]; then apply_tpl "$BENCH_DIR/scenarios/manifests/release-backends.yaml"; fi
  k -n bench-demo rollout status deploy --timeout=300s >&2 || die "bench-demo did not become ready"
}

teardown_shared() {
  [ "$keep" = yes ] && return 0
  k delete namespace bench-demo bench-load --ignore-not-found --wait=true >&2 || true
  rm -f "$RUN_DIR"/secrets/*.key "$RUN_DIR"/secrets/demo-password "$RUN_DIR"/secrets/login.json
}

# --- One gateway, in a subshell so that its functions and traps stay its own.
run_gateway() (
  GW_ID="$1"
  GW_NS="bench-$GW_ID" GW_NAME=bench GW_INFRA="" GW_WAF=no GW_CORAZA=no
  export GW_ID GW_NS GW_NAME GW_INFRA
  # shellcheck source=/dev/null
  . "$BENCH_DIR/gateways/$GW_ID/gateway.sh"
  snapshot "$RUN_DIR/meta/$GW_ID.before"
  local fp0
  fp0="$(gwapi_fingerprint)"

  teardown_gateway() {
    set +e
    # Before anything goes: the Gateway's and routes' status and the last of
    # every container's log in the gateway's namespace, for a run that failed.
    local d="$RUN_DIR/meta/$GW_ID-diag" p c
    mkdir -p "$d"
    k -n "$GW_NS" get gateway "$GW_NAME" -o yaml > "$d/gateway.yaml" 2>&1
    k -n bench-demo get httproutes,grpcroutes -o yaml > "$d/routes.yaml" 2>&1
    for p in $(k -n "$GW_NS" get pods -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
      for c in $(k -n "$GW_NS" get pod "$p" -o jsonpath='{.spec.containers[*].name}' 2>/dev/null); do
        k -n "$GW_NS" logs "$p" -c "$c" --tail=300 > "$d/$p.$c.log" 2>&1
      done
    done
    log "removing $GW_ID"
    # A borrowed Argo Rollouts controller goes back first, whatever failed.
    if declare -F argo_return >/dev/null; then argo_return; fi
    k delete httproute -n bench-demo -l mxwaf-bench-release=true --ignore-not-found --wait=true >&2
    delete_tpl "$BENCH_DIR/scenarios/manifests/routes.yaml"
    k delete httproute -n bench-demo -l mxwaf-bench-extra=true --ignore-not-found --wait=true >&2
    gw_uninstall
    cleanup_controller_classes
    vendor_crds_delete
    k delete namespace "$GW_NS" --ignore-not-found --wait=true >&2
    snapshot "$RUN_DIR/meta/$GW_ID.after"
    compare_snapshots "$RUN_DIR/meta/$GW_ID.before" "$RUN_DIR/meta/$GW_ID.after" "$RUN_DIR/meta/$GW_ID.diff"
  }
  trap teardown_gateway EXIT

  log "installing $GW_ID"
  k create namespace "$GW_NS" --dry-run=client -o yaml | k apply --server-side -f - >&2
  k label namespace "$GW_NS" mxwaf-bench=true --overwrite >&2
  k -n "$GW_NS" create secret tls bench-tls --cert="$RUN_DIR/secrets/tls.crt" --key="$RUN_DIR/secrets/tls.key" \
    --dry-run=client -o yaml | k apply --server-side -f - >&2
  gw_install
  if [ "${TUNED:-0}" = 1 ]; then
    # Tuned runs apply the gateway's documented changes for the scenarios
    # (gateways/<name>/tuned.yaml); default runs measure it as installed.
    if declare -F gw_tuned_apply >/dev/null; then gw_tuned_apply; printf 'tuned\n' > "$RUN_DIR/meta/$GW_ID.tuned"
    else log "$GW_ID has no tuned configuration; measuring as installed"; fi
  fi
  [ "$(gwapi_fingerprint)" = "$fp0" ] || die "installing $GW_ID changed the Gateway API CRDs"
  apply_tpl "$BENCH_DIR/scenarios/manifests/gateway.yaml"
  wait_gateway
  apply_tpl "$BENCH_DIR/scenarios/manifests/routes.yaml"
  GW_ADDR="$(gw_addr)"
  export GW_ADDR
  wait_route bench.example.com /healthz
  if [ "$PROFILE" = low ]; then wait_route shop.example.com /api/items; fi
  node_budget_check "$LOAD_CPU"

  local s
  for s in $scenarios; do
    log "$GW_ID: scenario $s"
    mem_gate "$RUN_DIR/raw/$GW_ID-$s.load.json.mem"
    machine_load "$RUN_DIR/raw/$GW_ID-$s.load.json"
    WAF_STATE="${RUN_WAF:-off}"
    "scenario_${s//-/_}" || log "$GW_ID: scenario $s failed; continuing"
  done
)

# The load generator's ceiling: fortio straight at the backend, no gateway.
# A gateway result near it says more about the load side than the gateway
# (the summary flags it).
run_ceiling() (
  GW_ID=loadgen-direct WAF_STATE=off
  GW_ADDR="$(k -n bench-demo get svc backend -o jsonpath='{.spec.clusterIP}')"
  [ -n "$GW_ADDR" ] || die "no backend Service address"
  export GW_ID GW_ADDR
  gw_dataplane_pods() {
    k -n bench-demo get pods -l app=backend -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
  }
  log "measuring the load generator's ceiling"
  node_budget_check "$LOAD_CPU"
  mem_gate "$RUN_DIR/raw/loadgen-direct-ceiling.load.json.mem"
  machine_load "$RUN_DIR/raw/loadgen-direct-ceiling.load.json"
  fortio_run "$(mid ceiling-warmup)" ceiling warmup "$MAX_RATE_START" -c "$CONNECTIONS" -t "$WARMUP_DURATION" \
    "http://bench.example.com:8080/" || true
  max_rate "$(mid http1-max)" ceiling "$MAX_RATE_START" "http://bench.example.com:8080/"
)

# Shared objects go whatever stops the run (-k keeps them).
trap teardown_shared EXIT
setup_shared
status=0
if [ "$ceiling" = yes ]; then run_ceiling || log "the ceiling measurement failed; gateway results are not checked against it"
elif [ -n "${CEILING_FROM:-}" ]; then
  # A ceiling measured earlier with the same profile, copied in so that the
  # summary can still check results against it.
  [ -f "$CEILING_FROM/meta/profile.txt" ] && [ "$(cat "$CEILING_FROM/meta/profile.txt")" = "$PROFILE" ] \
    || die "CEILING_FROM is not a run of profile $PROFILE"
  cp "$CEILING_FROM"/raw/loadgen-direct-* "$RUN_DIR/raw/" && printf '%s\n' "$CEILING_FROM" > "$RUN_DIR/meta/ceiling-from.txt"
fi
for g in $gateways; do
  run_gateway "$g" || { status=1; log "$g failed; stopping so that the cluster can be inspected"; break; }
done
python3 -I "$BENCH_DIR/lib/summarize.py" "$RUN_DIR" > "$RUN_DIR/summary.md" || status=1
log "summary: $RUN_DIR/summary.md"
exit "$status"
