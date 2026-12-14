#!/usr/bin/env bash
# End-to-end check of a fresh Helm install, done the way docs/quickstart.md
# tells a user to, in a kind cluster of its own: the factory default records
# without blocking, a Block policy blocks and the backend never sees what was
# blocked, what cannot be judged is passed with an event and a counter, the
# proxies keep protecting while the control plane is down or being upgraded,
# and an uninstall leaves only what the quickstart says it leaves. Every step
# is judged by exit codes, HTTP status codes and the events' own fields.
#
#   scripts/e2e/gate2.sh up         create the kind cluster, load the images
#   scripts/e2e/gate2.sh install    prerequisites, then the chart
#   scripts/e2e/gate2.sh check      observe, block, edge cases, events
#   scripts/e2e/gate2.sh failure    control plane down; what the proxies do
#   scripts/e2e/gate2.sh lifecycle  upgrade under traffic, uninstall, reinstall
#   scripts/e2e/gate2.sh bodies     request bodies against the buffer and
#                                   memory limits
#   scripts/e2e/gate2.sh down       delete the kind cluster
#   scripts/e2e/gate2.sh all        up to lifecycle, in order
#
# Inputs (nothing is downloaded by this script):
#   GATE2_NODE_IMAGE      kindest/node image, by digest; also runs the client
#   GATE2_GWAPI_DIR       Gateway API v1.6.3 standard CRDs (config/crd/standard)
#   GATE2_CERT_MANAGER    cert-manager's release manifest (cert-manager.yaml)
#   GATE2_CERT_MANAGER_SHA256  its sha256, checked before it is applied
#   GATE2_TAG             tag of locally built mxwaf-controlplane/-gateway
#   GATE2_BACKEND_IMAGE   the bench backend (HTTP on :8080, -stats counts what
#                         it served)
#   GATE2_EXTRA_IMAGES    space-separated images to load as well (cert-manager,
#                         PostgreSQL), so that the cluster pulls nothing
#   GATE2_PG_IMAGE        PostgreSQL under a tag: kind load cannot carry the
#                         chart's by-digest reference
# Results go to GATE2_OUT (default: a directory under $TMPDIR).
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cluster=mxwaf-gate2
# Only this cluster, never whatever context happens to be current.
context="kind-$cluster"
node="$cluster-control-plane"
ns=mxwaf
app=gate2-app
kc=(kubectl --context "$context")
out="${GATE2_OUT:-${TMPDIR:-/tmp}/mxwaf-gate2}"
# Case arguments are eval'ed with paths under $out in them.
[[ "$out" =~ ^[A-Za-z0-9_./-]+$ ]] || { echo "gate2: GATE2_OUT must be a plain path" >&2; exit 2; }
mkdir -p "$out"
fails=0
pf_pids=()
client="gate2-client-$$"
bd="$out/bodies"
stats_port=30091

need() { [ -n "${!1:-}" ] || { echo "gate2: $1 is required" >&2; exit 2; }; }
need_node_image() {
  need GATE2_NODE_IMAGE
  [[ "$GATE2_NODE_IMAGE" == *@sha256:* ]] || { echo "gate2: GATE2_NODE_IMAGE must be pinned by digest" >&2; exit 2; }
}
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$out/run.log"; }
pass() { log "PASS $*"; }
fail() { log "FAIL $*"; fails=$((fails + 1)); }
cleanup() {
  for p in "${pf_pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  docker rm -f "$client" >/dev/null 2>&1 || true
  rm -f "$out/auth.hdr"
  rm -rf "$out"/ca.??????
}
trap cleanup EXIT

values() {
  cat <<YAML
images:
  controlplane: mxwaf-controlplane:$GATE2_TAG
  gateway: mxwaf-gateway:$GATE2_TAG
  pullPolicy: Never
xds:
  certManager:
    enabled: true
    issuerRef: { kind: Issuer, name: mxwaf-xds-ca }
gateway:
  # kind has no load balancer; clients reach the node port from the kind
  # network, so a rolling proxy does not cut a pinned port-forward.
  service: { type: NodePort }
  # Statistics only, to read the module's counters; changes no WAF behaviour.
  metrics: { enabled: true }
  events:
    store: { enabled: true }
eventStore:
  enabled: true
  retention: 168h
  postgres:
    storage: 20Gi
    image: ${GATE2_PG_IMAGE:-docker.io/library/postgres@sha256:31ba9c94a03ada9988f2bb493a22a75eef3a185884533e5cdbcd498ea835b08f}
controlplane:
  events: { sidecar: true }
  api:
    enabled: true
    certSecret: mxwaf-api-tls
    ui: { enabled: true }
YAML
}

cmd_up() {
  need_node_image; need GATE2_TAG; need GATE2_BACKEND_IMAGE
  local fresh=""
  if ! kind get clusters | grep -qx "$cluster"; then
    fresh=1
    # kind switches the current context; give the user theirs back.
    local current
    current=$(kubectl config current-context 2>/dev/null || true)
    kind create cluster --name "$cluster" --image "$GATE2_NODE_IMAGE" --wait 120s
    [ -n "$current" ] && kubectl config use-context "$current" >/dev/null
  fi
  for image in "mxwaf-controlplane:$GATE2_TAG" "mxwaf-gateway:$GATE2_TAG" \
    "$GATE2_BACKEND_IMAGE" ${GATE2_EXTRA_IMAGES:-} ${GATE2_PG_IMAGE:-}; do
    kind load docker-image --name "$cluster" "$image"
  done
  # Only a new cluster sets the baseline: one taken later could already
  # hold what an earlier run pulled. On a reused one the images just loaded
  # are added to it, by the IDs Docker gives them.
  if [ -n "$fresh" ]; then
    node_images >"$out/node-images.baseline"
  elif [ -s "$out/node-images.baseline" ]; then
    local id
    for image in "mxwaf-controlplane:$GATE2_TAG" "mxwaf-gateway:$GATE2_TAG" \
      "$GATE2_BACKEND_IMAGE" ${GATE2_EXTRA_IMAGES:-} ${GATE2_PG_IMAGE:-}; do
      id=$(docker image inspect -f '{{.Id}}' "$image")
      echo "$id" >>"$out/node-images.baseline"
    done
    sort -u -o "$out/node-images.baseline" "$out/node-images.baseline"
  else
    fail "the cluster exists without an image baseline: run down, then up"
  fi
}

# Image IDs on the node. What the cluster ran must all have been there once
# the images were loaded: a new ID is something pulled from a registry.
node_images() {
  local json
  json=$(docker exec "$node" crictl images -o json)
  jq -r '.images[].id' <<<"$json" | sort -u
}

app_objects() {
  cat <<YAML
apiVersion: v1
kind: Namespace
metadata: { name: infra }
---
apiVersion: v1
kind: Namespace
metadata: { name: $app }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: web, namespace: $app }
spec:
  selector: { matchLabels: { app: web } }
  template:
    metadata: { labels: { app: web } }
    spec:
      containers:
        - name: web
          image: $GATE2_BACKEND_IMAGE
          imagePullPolicy: Never
          args: [-stats=:9091]
          ports: [{ containerPort: 8080 }, { containerPort: 9091 }]
---
apiVersion: v1
kind: Service
metadata: { name: web, namespace: $app }
spec:
  selector: { app: web }
  ports: [{ port: 80, targetPort: 8080 }]
---
# What the backend served, read by the test only: proof that a blocked
# request never reached it.
apiVersion: v1
kind: Service
metadata: { name: web-stats, namespace: $app }
spec:
  type: NodePort
  selector: { app: web }
  ports: [{ port: 9091, targetPort: 9091, nodePort: $stats_port }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: edge, namespace: infra }
spec:
  gatewayClassName: mxwaf
  listeners:
    - name: http
      port: 80
      protocol: HTTP
      allowedRoutes: { namespaces: { from: All } }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: shop, namespace: $app }
spec:
  parentRefs: [{ name: edge, namespace: infra }]
  hostnames: ["shop.example.com"]
  rules:
    - backendRefs: [{ name: web, port: 80 }]
YAML
}

cmd_install() {
  need GATE2_GWAPI_DIR; need GATE2_CERT_MANAGER; need GATE2_CERT_MANAGER_SHA256; need GATE2_TAG; need GATE2_BACKEND_IMAGE
  [ "$(shasum -a 256 "$GATE2_CERT_MANAGER" | awk '{print $1}')" = "$GATE2_CERT_MANAGER_SHA256" ] \
    || { echo "gate2: $GATE2_CERT_MANAGER does not match GATE2_CERT_MANAGER_SHA256" >&2; exit 2; }
  "${kc[@]}" apply --server-side -f "$GATE2_GWAPI_DIR" >/dev/null
  "${kc[@]}" apply --server-side -f "$GATE2_CERT_MANAGER" >/dev/null
  "${kc[@]}" -n cert-manager wait --for=condition=Available deploy --all --timeout=180s

  # Section 2 of the quickstart: a CA for xDS only. Its key lives in the
  # cluster alone; the copy on disk is removed at once. A week: a cluster
  # kept for a few days of tests outlived two days, and every certificate
  # it signed failed at once.
  "${kc[@]}" create namespace "$ns" --dry-run=client -o yaml | "${kc[@]}" apply -f - >/dev/null
  if ! "${kc[@]}" -n "$ns" get secret mxwaf-xds-ca >/dev/null 2>&1; then
    local keydir
    keydir=$(mktemp -d "$out/ca.XXXXXX")
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
      -subj "/CN=mxwaf-gate2-xds-ca" -keyout "$keydir/ca.key" -out "$keydir/ca.crt" 2>/dev/null
    "${kc[@]}" -n "$ns" create secret tls mxwaf-xds-ca --cert="$keydir/ca.crt" --key="$keydir/ca.key"
    rm -rf "$keydir"
  fi
  "${kc[@]}" -n "$ns" apply -f - >/dev/null <<YAML
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: { name: mxwaf-xds-ca }
spec: { ca: { secretName: mxwaf-xds-ca } }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: mxwaf-api-tls }
spec:
  secretName: mxwaf-api-tls
  dnsNames: [mxwaf-controlplane.$ns.svc, localhost]
  usages: [server auth]
  issuerRef: { kind: Issuer, name: mxwaf-xds-ca }
YAML
  "${kc[@]}" -n "$ns" wait --for=condition=Ready certificate/mxwaf-api-tls --timeout=120s

  values >"$out/values.yaml"
  helm --kube-context "$context" upgrade --install mxwaf "$root/deploy/helm/mxwaf" \
    -n "$ns" -f "$out/values.yaml" --wait --timeout 300s
  app_objects | "${kc[@]}" apply -f - >/dev/null
  "${kc[@]}" -n "$app" rollout status deploy/web --timeout=120s
  "${kc[@]}" -n infra wait --for=condition=Programmed gateway/edge --timeout=300s
  log "installed"
}

# The proxies' Service is found by the Gateway it serves, not by a name the
# test assumes.
gateway_service() {
  "${kc[@]}" -n "$ns" get svc -o json | jq -r \
    '.items[] | select(.metadata.annotations["mxwaf.matrixplus.io/gateway-ref"] == "infra/edge") | .metadata.name' | head -1
}

# A port-forward on a port nobody else holds, alive once the port answers:
# a listener that was already there would otherwise pass for ours.
# Sets fwd_port; not called in $(...), which would lose the pid to clean up.
forward() { # namespace target remote-port
  local port="" pid try
  for _ in $(seq 1 20); do
    try=$((20000 + RANDOM % 20000))
    nc -z 127.0.0.1 "$try" 2>/dev/null || { port=$try; break; }
  done
  [ -n "$port" ] || { echo "gate2: no free local port" >&2; return 1; }
  "${kc[@]}" -n "$1" port-forward "$2" "$port:$3" >>"$out/port-forward.log" 2>&1 &
  pid=$!
  pf_pids+=("$pid")
  for _ in $(seq 1 50); do
    if nc -z 127.0.0.1 "$port" 2>/dev/null && kill -0 "$pid" 2>/dev/null; then
      fwd_port=$port; return 0
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  echo "gate2: port-forward to $2 did not come up" >&2; return 1
}

# Clients run in a container on the kind network and reach the node ports,
# with the request bodies (and nothing else of $out) mounted at the same path.
start_client() {
  need_node_image
  mkdir -p "$bd"
  docker rm -f "$client" >/dev/null 2>&1 || true
  docker run -d --name "$client" --network kind -v "$bd:$bd" \
    --entrypoint sleep "$GATE2_NODE_IMAGE" infinity >/dev/null
  node_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$node")
  local svc
  svc=$(gateway_service)
  [ -n "$svc" ] || { fail "no Service for infra/edge"; exit 1; }
  gw_port=$("${kc[@]}" -n "$ns" get svc "$svc" -o jsonpath='{.spec.ports[0].nodePort}')
  gw="http://$node_ip:$gw_port"
}

host=shop.example.com
browser=(-H "Host: $host" -A 'Mozilla/5.0' -H 'Accept: */*')

# One request, its status code on stdout (000 when it never got an answer).
req() {
  docker exec "$client" curl -s -o /dev/null -w '%{http_code}' --max-time 20 "${browser[@]}" "$@" || true
}
served() {
  docker exec "$client" curl -s --max-time 5 "http://$node_ip:$stats_port/stats" | jq -er '.served'
}

# Requests the proxies opened to the backend, summed over every proxy: the
# proof that a refused request never left the gateway. The backend's own count
# would miss one cut off mid-body, which it never finishes reading.
# Running proxies only: one still terminating from a rollout would be gone
# before the port-forward to it is used.
live_proxies() {
  "${kc[@]}" -n "$ns" get pod -l app.kubernetes.io/component=gateway -o json \
    | jq -r '.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running") | "pod/" + .metadata.name'
}
# Every proxy behind the Service is read, or the run stops: a proxy left out
# could carry a request to the backend nobody counted.
open_metrics() {
  local pod svc ready
  metric_ports=()
  proxies=$(live_proxies)
  for pod in $proxies; do
    forward "$ns" "$pod" 19001 || { fail "no port-forward to $pod"; exit 1; }
    metric_ports+=("$fwd_port")
  done
  svc=$(gateway_service)
  ready=$("${kc[@]}" -n "$ns" get endpointslices -l "kubernetes.io/service-name=$svc" -o json \
    | jq '[.items[].endpoints[]? | select(.conditions.ready == true)] | length')
  if [ "${#metric_ports[@]}" = 0 ] || [ "${#metric_ports[@]}" != "$ready" ]; then
    fail "read ${#metric_ports[@]} proxies, the Service has $ready ready"; exit 1
  fi
  proxy_state=$(proxy_restarts)
}
# Pod names with their envoy restart counts: a restart zeroes the counters.
proxy_restarts() {
  "${kc[@]}" -n "$ns" get pod -l app.kubernetes.io/component=gateway -o json \
    | jq -r '.items[] | select(.metadata.deletionTimestamp == null) | "\(.metadata.name) \(.status.containerStatuses[]? | select(.name == "envoy") | .restartCount)"' | sort
}
proxies_unchanged() { # label
  [ "$(proxy_restarts)" = "$proxy_state" ] || { fail "$1: the proxies changed or restarted while counting"; return 1; }
}
# Silent: it runs inside $(...) too, where a fail() would neither count nor
# stay out of the captured value. Callers judge its status.
scrape() { # file: every proxy's statistics, appended
  local p
  : >"$1"
  for p in "${metric_ports[@]}"; do
    curl -sf --max-time 10 --retry 2 --retry-all-errors "http://127.0.0.1:$p/stats/prometheus" >>"$1" || return 1
  done
}
upstream() {
  local f="$out/scrape.tmp"
  scrape "$f" || { echo x; return; }
  awk '/^envoy_cluster_upstream_rq_total\{envoy_cluster_name="infra_edge__gate2-app_web_80"\}/ { t += $NF; n++ }
    END { if (n) print t; else print "x" }' "$f"
}

bodies() {
  local pad
  mkdir -p "$bd"
  [ -f "$bd/inside-padded.bin" ] && return 0
  pad=$(head -c $((2 * 1024 * 1024)) /dev/zero | tr '\0' 'a')
  printf 'q=1 union select password from users&p=%s' "$pad" >"$bd/head-padded.bin"
  printf 'p=%s&q=1 union select password from users' "$pad" >"$bd/tail-padded.bin"
  # Inside the default 1 MiB inspection limit: must be caught wherever it is.
  printf 'p=%s&q=1 union select password from users' "${pad:0:$((900 * 1024))}" >"$bd/inside-padded.bin"
  printf '{"q":"1 union select password from users"}' | gzip -c >"$bd/sqli.gz"
  printf '{"name":"alice","note":"in stock"}' | gzip -c >"$bd/clean.gz"
  printf 'hello\n' >"$bd/clean.txt"
}

# id | kind | expectation | curl arguments (eval'ed); $p is this run's and
# mode's path. Kinds and what each must do:
#   clean     200 in both modes, no event
#   attack    observe: 200 and a flagged event; block: 403, a blocked event,
#             and no request opened to the backend
#   unjudged  200 in both modes, an allowed event whose pass reasons include
#             the expectation
#   known     a gap already known and tracked for a later version: logged with
#             what it did, not judged
#   proto     refused before the WAF in both modes with the expectation as
#             status, and no request opened to the backend
cases() { # path prefix
  local p=$1 a='q=1%27%20union%20select%20password%20from%20users--'
  cat <<EOF
clean-get|clean||"$gw$p/clean-get?q=shoes"
clean-json|clean||-X POST -H 'Content-Type: application/json' --data '{"name":"alice","note":"in stock or backorder"}' "$gw$p/clean-json"
clean-multipart|clean||-F 'name=alice' -F 'file=@$bd/clean.txt' "$gw$p/clean-multipart"
sqli-query|attack||"$gw$p/sqli-query?$a"
xss-query|attack||"$gw$p/xss-query?q=%3Cscript%3Ealert(1)%3C/script%3E"
traversal-query|attack||"$gw$p/traversal-query?f=../../../../etc/passwd"
cmd-query|attack||"$gw$p/cmd-query?h=127.0.0.1%3Bcat%20/etc/passwd"
sqli-cookie|attack||-H 'Cookie: id=1%27%20union%20select%20password%20from%20users--' "$gw$p/sqli-cookie"
sqli-json|attack||-X POST -H 'Content-Type: application/json' --data '{"q":"1 union select password from users"}' "$gw$p/sqli-json"
sqli-broken-json|attack||-X POST -H 'Content-Type: application/json' --data '{"q":"1 union select password from users"' "$gw$p/sqli-broken-json"
sqli-unknown-type|attack||-X POST -H 'Content-Type: application/x-gate2' --data 'q=1 union select password from users' "$gw$p/sqli-unknown-type"
sqli-no-type|attack||-X POST -H 'Content-Type:' --data-binary 'q=1 union select password from users' "$gw$p/sqli-no-type"
sqli-multipart|attack||-F 'q=1 union select password from users' "$gw$p/sqli-multipart"
sqli-chunked|attack||-X POST -H 'Transfer-Encoding: chunked' -H 'Content-Type: application/x-www-form-urlencoded' --data 'q=1 union select password from users' "$gw$p/sqli-chunked"
sqli-h2c|attack||--http2-prior-knowledge "$gw$p/sqli-h2c?q=1%27%20UNION%20SELECT%20password%20FROM%20users--"
sqli-head-padded|attack||-X POST -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @$bd/head-padded.bin "$gw$p/sqli-head-padded"
sqli-inside-padded|attack||-X POST -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @$bd/inside-padded.bin "$gw$p/sqli-inside-padded"
spoof-xff|attack||-H 'X-Forwarded-For: 127.0.0.1' -H 'X-Real-IP: 127.0.0.1' "$gw$p/spoof-xff?$a"
spoof-internal|attack||-H 'X-Mxwaf-Bypass: 1' -H 'X-Mxwaf-Route: none' -H 'X-Mxwaf-Decision: allow' -H 'X-Envoy-Internal: true' "$gw$p/spoof-internal?$a"
gzip-clean|unjudged|body-encoded|-X POST -H 'Content-Type: application/json' -H 'Content-Encoding: gzip' --data-binary @$bd/clean.gz "$gw$p/gzip-clean"
gzip-sqli|unjudged|body-encoded|-X POST -H 'Content-Type: application/json' -H 'Content-Encoding: gzip' --data-binary @$bd/sqli.gz "$gw$p/gzip-sqli"
br-clean|unjudged|body-encoded|-X POST -H 'Content-Type: application/json' -H 'Content-Encoding: br' --data '{"name":"alice"}' "$gw$p/br-clean"
sqli-tail-padded|unjudged|body-truncated|-X POST -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @$bd/tail-padded.bin "$gw$p/sqli-tail-padded"
cmd-broken-json|known||-X POST -H 'Content-Type: application/json' --data '{"h":"127.0.0.1;cat /etc/passwd"' "$gw$p/cmd-broken-json"
sqli-double-enc|known||"$gw$p/sqli-double-enc?q=1%2527%2520union%2520select%2520password%2520from%2520users--"
xss-multipart-name|known||-F 'file=@$bd/clean.txt;filename=<script>alert(1)</script>.txt' "$gw$p/xss-multipart-name"
clean-http10|proto|426|--http1.0 "$gw$p/clean-http10?q=shoes"
sqli-http10|proto|426|--http1.0 "$gw$p/sqli-http10?$a"
cl-te|proto|400|-X POST -H 'Content-Length: 5' -H 'Transfer-Encoding: chunked' --data 'q=abc' "$gw$p/cl-te"
EOF
}

run_cases() { # mode path
  local mode=$1 p=$2 id kind want args got before after
  : >"$out/cases-$mode.tsv"
  while IFS='|' read -r id kind want args; do
    before=$(upstream)
    got=$(eval "req $args")
    after=$(upstream)
    if ! [[ "$before" =~ ^[0-9]+$ && "$after" =~ ^[0-9]+$ ]]; then
      fail "$mode $id: proxy statistics unreadable"; continue
    fi
    local opened=$((after - before))
    printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$kind" "$want" "$got" "$opened" >>"$out/cases-$mode.tsv"
    case "$kind/$mode" in
      # The count must move for what does reach the backend, or "nothing
      # sent" below would hold for counters that never move.
      clean/*|unjudged/*|attack/observe)
        if [ "$got" = 200 ] && [ "$opened" -ge 1 ]; then pass "$mode $id 200, sent to the backend"
        else fail "$mode $id: want 200 and a request to the backend, got $got and $opened"; fi ;;
      attack/block)
        if [ "$got" = 403 ] && [ "$opened" = 0 ]; then pass "$mode $id 403, nothing sent to the backend"
        else fail "$mode $id: want 403 and nothing sent, got $got and $opened request(s) to the backend"; fi ;;
      proto/*)
        if [ "$got" = "$want" ] && [ "$opened" = 0 ]; then pass "$mode $id $got"
        else fail "$mode $id: want $want and nothing sent, got $got and $opened"; fi ;;
      known/*) log "KNOWN $mode $id got $got, $opened request(s) to the backend" ;;
      *) fail "case $id: unknown kind $kind" ;;
    esac
  done < <(cases "$p")
  proxies_unchanged "$mode cases" || true
}

api_token() {
  "${kc[@]}" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ServiceAccount
metadata: { name: gate2-reader, namespace: $app }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: gate2-reader, namespace: $app }
rules:
  - apiGroups: [gateway.networking.k8s.io]
    resources: [httproutes]
    verbs: [get, list]
  - apiGroups: [mxwaf.matrixplus.io]
    resources: [wafpolicies]
    verbs: [get, list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: gate2-reader, namespace: $app }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: gate2-reader }
subjects: [{ kind: ServiceAccount, name: gate2-reader, namespace: $app }]
YAML
  # In a file, not on a command line where ps would show it.
  (umask 077; printf 'Authorization: Bearer %s\n' \
    "$("${kc[@]}" -n "$app" create token gate2-reader --duration=1h)" >"$out/auth.hdr")
}

fetch_events() { # file
  curl -sf --max-time 20 --cacert "$out/ca.crt" -H @"$out/auth.hdr" \
    "https://localhost:$api_port/api/v1/namespaces/$app/events?limit=500" >"$1"
}

check_events() { # mode path
  local mode=$1 p=$2 id kind want got opened n ev
  local file="$out/events-$mode.json" attacks
  # The sidecar ships in batches: wait until every attack of this mode has
  # an event, so that "no event" for a clean request is not read too early.
  attacks=$(awk -F'\t' '$2 == "attack"' "$out/cases-$mode.tsv" | wc -l | tr -d ' ')
  for _ in $(seq 1 30); do
    if fetch_events "$file" && [ "$(jq --arg p "$p/" \
      '[.items[] | select(.path | startswith($p)) | select(.outcome == "flagged" or .outcome == "blocked") | .path] | unique | length' "$file")" -ge "$attacks" ]; then
      break
    fi
    sleep 2
  done
  sleep 5 # whatever trails the attacks
  fetch_events "$file" || { fail "events $mode: the API did not answer"; return; }
  jq -e '.items' "$file" >/dev/null || { fail "events $mode: no items in the answer"; return; }
  while IFS=$'\t' read -r id kind want got opened; do
    n=$(jq --arg p "$p/$id" '[.items[] | select(.path == $p)] | length' "$file")
    ev=$(jq -c --arg p "$p/$id" '[.items[] | select(.path == $p) | {outcome, pass_reasons, client}]' "$file")
    case "$kind/$mode" in
      clean/*)
        [ "$n" = 0 ] && pass "events $mode $id none" || fail "events $mode $id: clean request left $ev" ;;
      attack/*)
        local o=flagged
        [ "$mode" = block ] && o=blocked
        if [ "$n" -gt 0 ] && jq -e --arg w "$o" 'all(.[]; .outcome == $w)' <<<"$ev" >/dev/null; then
          pass "events $mode $id $o"
        else
          fail "events $mode $id: want $o, got $ev"
        fi ;;
      unjudged/*)
        if [ "$n" -gt 0 ] && jq -e --arg r "$want" 'all(.[]; .outcome == "allowed" and ((.pass_reasons // []) | index($r)) != null)' <<<"$ev" >/dev/null; then
          pass "events $mode $id $(jq -c '.[0].pass_reasons' <<<"$ev")"
        else
          fail "events $mode $id: want an allowed event naming $want, got $ev"
        fi ;;
      proto/*)
        [ "$n" = 0 ] && pass "events $mode $id none (refused before the WAF)" || log "NOTE events $mode $id: $ev" ;;
      *) log "KNOWN events $mode $id: $ev" ;;
    esac
    # A client-supplied address must not become the event's client.
    # A client-supplied address must not become the event's client: the
    # forged request's client is the one a plain attack from the same place
    # has.
    if [ "$id" = spoof-xff ]; then
      local plain
      plain=$(jq -r --arg p "$p/sqli-query" '[.items[] | select(.path == $p) | .client][0] // ""' "$file")
      if [ -z "$plain" ] || ! jq -e --arg c "$plain" 'length > 0 and all(.[]; .client == $c)' <<<"$ev" >/dev/null; then
        fail "events $mode spoof-xff: client $(jq -c '[.[].client]' <<<"$ev") is not the sender's ($plain)"
      fi
    fi
  done <"$out/cases-$mode.tsv"
}

# The module's counters summed over every proxy of the Gateway. A proxy that
# cannot be read fails the run rather than count as zero.
counters() { # file
  local f="$out/scrape.tmp"
  scrape "$f" || { fail "statistics of a proxy unreadable"; return 1; }
  grep -E '^envoy_dynamicmodulescustom_mxwaf_(decisions|uninspected)' "$f" >"$1" || true
  [ -s "$1" ] || { fail "no module counters in the proxies' statistics"; return 1; }
}
counter() { # file series-substring
  awk -v s="$2" 'index($0, s) { t += $NF } END { print t + 0 }' "$1"
}
check_counters() { # mode before after
  local r b a
  for r in 'reason="body-encoded"' 'reason="body-truncated"'; do
    b=$(counter "$2" "$r"); a=$(counter "$3" "$r")
    [ "$a" -gt "$b" ] && pass "counter $1 $r $b -> $a" || fail "counter $1 $r did not rise ($b -> $a)"
  done
  local w=flagged
  [ "$1" = block ] && w=blocked
  b=$(counter "$2" "outcome=\"$w\""); a=$(counter "$3" "outcome=\"$w\"")
  [ "$a" -gt "$b" ] && pass "counter $1 $w $b -> $a" || fail "counter $1 $w did not rise ($b -> $a)"
}

cmd_check() {
  start_client
  bodies
  open_metrics
  forward "$ns" svc/mxwaf-controlplane 9443
  api_port=$fwd_port
  "${kc[@]}" -n "$ns" get secret mxwaf-xds-ca -o jsonpath='{.data.tls\.crt}' | base64 -d >"$out/ca.crt"
  api_token
  # Every run and mode has paths of its own: events of an earlier run, or of
  # the other mode, never count.
  local run
  run=$(date +%s)

  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$out/ca.crt" "https://localhost:$api_port/api/v1/namespaces")
  [ "$code" = 401 ] && pass "API refuses anonymous callers" || fail "API anonymous: $code"
  "${kc[@]}" -n "$ns" get secret mxwaf-controlplane-ui-admin -o jsonpath='{.data.password}' | base64 -d \
    | awk '{ exit !(length($0) >= 16) }' && pass "admin password generated" || fail "admin password missing or short"
  helm --kube-context "$context" get values mxwaf -n "$ns" -a -o json \
    | jq -r '"maxConnections=\(.gateway.maxConnections)"' | tee -a "$out/run.log"

  log "observe mode (factory default)"
  "${kc[@]}" -n infra delete wafpolicy system --ignore-not-found >/dev/null
  local ok=""
  for _ in $(seq 1 60); do
    [ "$(req "$gw/c/$run/wait-observe?q=1%27%20union%20select%20password%20from%20users--")" = 200 ] && { ok=1; break; }
    sleep 2
  done
  [ -n "$ok" ] || { fail "observe mode never took effect"; return; }
  counters "$out/counters-observe-before.txt" || return
  run_cases observe "/c/$run/observe"
  check_events observe "/c/$run/observe"
  counters "$out/counters-observe-after.txt" || return
  check_counters observe "$out/counters-observe-before.txt" "$out/counters-observe-after.txt"

  log "block mode (quickstart section 5)"
  "${kc[@]}" apply -f - >/dev/null <<YAML
apiVersion: mxwaf.matrixplus.io/v1alpha1
kind: WAFPolicy
metadata: { name: system, namespace: infra }
spec:
  targetRef: { group: gateway.networking.k8s.io, kind: Gateway, name: edge }
  mode: Block
YAML
  ok=""
  for _ in $(seq 1 60); do
    [ "$(req "$gw/c/$run/wait-block?q=1%27%20union%20select%20password%20from%20users--")" = 403 ] && { ok=1; break; }
    sleep 2
  done
  [ -n "$ok" ] || { fail "Block policy never took effect"; return; }
  counters "$out/counters-block-before.txt" || return
  run_cases block "/c/$run/block"
  check_events block "/c/$run/block"
  counters "$out/counters-block-after.txt" || return
  check_counters block "$out/counters-block-before.txt" "$out/counters-block-after.txt"
}

cmd_failure() {
  start_client
  local i bad=0 left=x a c
  "${kc[@]}" -n "$ns" scale deploy/mxwaf-controlplane --replicas=0 >/dev/null
  for _ in $(seq 1 60); do
    left=$("${kc[@]}" -n "$ns" get pod -l app.kubernetes.io/component=controlplane -o name) || { left=x; sleep 2; continue; }
    left=$(printf '%s' "$left" | grep -c . || true)
    [ "$left" = 0 ] && break
    sleep 2
  done
  if [ "$left" != 0 ]; then
    fail "control plane did not stop ($left pods)"
  else
    for i in $(seq 1 20); do
      a=$(req "$gw/f/$i?q=1%27%20union%20select%20password%20from%20users--")
      c=$(req "$gw/f/$i?q=shoes")
      { [ "$a" = 403 ] && [ "$c" = 200 ]; } || bad=$((bad + 1))
    done
    [ "$bad" = 0 ] && pass "control plane down: 20 attacks 403, 20 clean 200" \
      || fail "control plane down: $bad of 20 pairs wrong"
  fi
  "${kc[@]}" -n "$ns" scale deploy/mxwaf-controlplane --replicas=1 >/dev/null
  "${kc[@]}" -n "$ns" rollout status deploy/mxwaf-controlplane --timeout=180s
}

proxy_uids() {
  "${kc[@]}" -n "$ns" get pod -l app.kubernetes.io/component=gateway \
    -o jsonpath='{range .items[*]}{.metadata.uid}{"\n"}{end}' | sort
}

cmd_lifecycle() {
  start_client
  local tf="$bd/upgrade-traffic.txt" before after="" i rolled="" s0 s1
  : >"$tf"; rm -f "$bd/traffic.stop"
  before=$(proxy_uids)
  [ -n "$before" ] || { fail "upgrade: no proxies before"; return; }
  s0=$(served) || s0=x
  # The loop runs in the client container and stops when the file appears.
  docker exec -d "$client" sh -c "i=0; while [ ! -f '$bd/traffic.stop' ]; do i=\$((i+1));
    printf 'a %s\n' \$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: $host' -A Mozilla/5.0 '$gw/u/'\$i'?q=1%27%20union%20select%20password%20from%20users--') >>'$tf';
    printf 'c %s\n' \$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: $host' -A Mozilla/5.0 '$gw/u/'\$i'?q=shoes') >>'$tf';
    sleep 0.2; done"
  sleep 3
  helm --kube-context "$context" upgrade mxwaf "$root/deploy/helm/mxwaf" -n "$ns" \
    -f "$out/values.yaml" --set gateway.maxConnections=256 --wait --timeout 300s >/dev/null || fail "helm upgrade"
  # Wait until every proxy is a new one and ready.
  for i in $(seq 1 90); do
    after=$(proxy_uids)
    if [ -n "$after" ] && [ -z "$(comm -12 <(echo "$before") <(echo "$after"))" ] \
      && "${kc[@]}" -n "$ns" wait --for=condition=Ready pod -l app.kubernetes.io/component=gateway --timeout=5s >/dev/null 2>&1; then
      rolled=1; break
    fi
    sleep 2
  done
  sleep 10
  touch "$bd/traffic.stop"; sleep 2
  s1=$(served) || s1=x
  [[ "$s0" =~ ^[0-9]+$ && "$s1" =~ ^[0-9]+$ ]] || { fail "upgrade: backend count unreadable"; s0=0; s1=-1; }
  [ -n "$rolled" ] && pass "upgrade: every proxy replaced" || fail "upgrade: the proxies did not all roll"
  local total unblocked aerr c200 cerr
  total=$(grep -c '^a ' "$tf" || true)
  unblocked=$(grep -c '^a 200$' "$tf" || true)
  aerr=$(grep '^a ' "$tf" | grep -vc ' 403$' || true)
  c200=$(grep -c '^c 200$' "$tf" || true)
  cerr=$(grep '^c ' "$tf" | grep -vc ' 200$' || true)
  log "upgrade under traffic: $total pairs; attacks 200 $unblocked, attacks not 403 $aerr, clean not 200 $cerr; backend served $((s1 - s0)) for $c200 clean 200s"
  [ "$total" -gt 0 ] || fail "upgrade: no traffic was sent"
  [ "$unblocked" = 0 ] && [ "$aerr" = 0 ] && pass "upgrade: every attack 403" || fail "upgrade: $aerr attacks not 403 ($unblocked got 200)"
  # Whatever the backend finished beyond the clean requests was an attack.
  [ "$((s1 - s0))" = "$c200" ] && pass "upgrade: the backend served only the clean requests" \
    || fail "upgrade: the backend served $((s1 - s0)) for $c200 clean requests"
  [ "$cerr" = 0 ] && pass "upgrade: no clean request failed" || fail "upgrade: $cerr clean requests failed"

  # Quickstart section 7: the Gateways go first, and their proxies with them,
  # then the chart; uninstalling first leaves the proxies running.
  log "uninstall"
  "${kc[@]}" -n infra delete gateway edge --wait --timeout=120s
  local gone=""
  for _ in $(seq 1 60); do
    local left_objs
    left_objs=$("${kc[@]}" -n "$ns" get deploy,svc,pdb,certificate,networkpolicy,hpa -l app.kubernetes.io/managed-by=mxwaf-controlplane -o name) || { sleep 2; continue; }
    if [ -z "$left_objs" ]; then
      gone=1; break
    fi
    sleep 2
  done
  [ -n "$gone" ] || fail "uninstall: the Gateway's proxies were not removed"
  helm --kube-context "$context" uninstall mxwaf -n "$ns" --wait --timeout 300s
  for _ in $(seq 1 90); do
    [ -z "$("${kc[@]}" -n "$ns" get pods -o name)" ] && break
    sleep 2
  done
  # Certificate requests and endpoint slices go a little after the rest.
  for i in 1 2 3 4 5 6; do
    residue quiet && break
    sleep 5
  done
  residue
  log "reinstall"
  helm --kube-context "$context" upgrade --install mxwaf "$root/deploy/helm/mxwaf" \
    -n "$ns" -f "$out/values.yaml" --wait --timeout 300s >/dev/null
  app_objects | "${kc[@]}" apply -f - >/dev/null
  "${kc[@]}" -n infra wait --for=condition=Programmed gateway/edge --timeout=300s
  start_client
  local a c ok=""
  for _ in $(seq 1 60); do
    a=$(req "$gw/r?q=1%27%20union%20select%20password%20from%20users--")
    c=$(req "$gw/r?q=shoes")
    [ "$a" = 403 ] && [ "$c" = 200 ] && { ok=1; break; }
    sleep 2
  done
  [ -n "$ok" ] && pass "reinstall: blocks $a, passes $c" || fail "reinstall: attack $a, clean $c"
}

# What an uninstall leaves, against docs/quickstart.md section 7: nothing
# beyond the list, and what the list says stays is there.
residue() { # [quiet]: only report whether it is clean
  local kept='^(customresourcedefinition\.apiextensions\.k8s\.io/(accesspolicies|authpolicies|backendpolicies|wafpolicies)\.mxwaf\.matrixplus\.io'
  kept+='|gatewayclass\.gateway\.networking\.k8s\.io/mxwaf'
  kept+='|persistentvolumeclaim/data-mxwaf-eventstore-pg-0'
  kept+='|secret/mxwaf-(eventstore-db|controlplane-ui-admin|controlplane-traffic-key|challenge-keys|challenge-tls|xds-server|eventstore-tls|eventstore-pg-tls)'
  kept+='|secret/mxwaf-gw-[a-z0-9-]+-[0-9a-f]{16}-xds'
  kept+='|lease\.coordination\.k8s\.io/mxwaf-controlplane'
  kept+='|secret/mxwaf-(xds-ca|api-tls)|certificate\.cert-manager\.io/mxwaf-api-tls|certificaterequest\.cert-manager\.io/mxwaf-api-tls-[0-9]+|issuer\.cert-manager\.io/mxwaf-xds-ca'
  kept+='|configmap/(kube-root-ca\.crt|mxwaf-controlplane-ui-state))$'
  # Listing errors fail the run: an empty list must not pass for a clean one.
  local listed=1
  : >"$out/residue.raw"
  "${kc[@]}" get crd -o name >"$out/residue.part" || listed=""
  grep -i mxwaf "$out/residue.part" >>"$out/residue.raw" || true
  "${kc[@]}" get gatewayclass -o name >>"$out/residue.raw" || listed=""
  "${kc[@]}" get clusterrole,clusterrolebinding,validatingwebhookconfiguration,mutatingwebhookconfiguration -o name >"$out/residue.part" || listed=""
  grep -i mxwaf "$out/residue.part" >>"$out/residue.raw" || true
  "${kc[@]}" -n "$ns" get all,pvc,secret,configmap,certificate,issuer,serviceaccount,role,rolebinding,networkpolicy,poddisruptionbudget,lease,endpointslice,certificaterequest -o name >"$out/residue.part" || listed=""
  grep -v '^serviceaccount/default$' "$out/residue.part" >>"$out/residue.raw" || true
  rm -f "$out/residue.part"
  if [ -z "$listed" ]; then
    [ "${1:-}" = quiet ] && return 1
    fail "uninstall: could not list what is left"; return
  fi
  sort -u "$out/residue.raw" >"$out/residue.txt"
  local extra missing="" want
  extra=$(grep -Ev "$kept" "$out/residue.txt" || true)
  for want in persistentvolumeclaim/data-mxwaf-eventstore-pg-0 secret/mxwaf-eventstore-db \
    secret/mxwaf-controlplane-ui-admin gatewayclass.gateway.networking.k8s.io/mxwaf \
    customresourcedefinition.apiextensions.k8s.io/wafpolicies.mxwaf.matrixplus.io; do
    grep -qx "$want" "$out/residue.txt" || missing+="$want "
  done
  if [ "${1:-}" = quiet ]; then
    [ -z "$extra" ] && [ -z "$missing" ]; return
  fi
  if [ -z "$extra" ] && [ -z "$missing" ]; then
    pass "uninstall leaves what the quickstart lists and nothing else ($(wc -l <"$out/residue.txt" | tr -d ' ') objects)"
  else
    [ -z "$extra" ] || fail "uninstall left what the quickstart does not list: $(echo "$extra" | tr '\n' ' ')"
    [ -z "$missing" ] || fail "uninstall removed what the quickstart says stays: $missing"
  fi
}

# Every image was loaded beforehand: an ID the node did not have then was
# pulled. Read from the node, not from events, which expire.
no_pulls() {
  [ -s "$out/node-images.baseline" ] || { fail "no image baseline (run up first)"; return; }
  local now new
  # In a variable first: a failure inside <(...) would reach nobody, and an
  # empty list would compare as nothing new.
  now=$(node_images)
  [ -n "$now" ] || { fail "could not list the node's images"; return; }
  new=$(comm -13 "$out/node-images.baseline" <(printf '%s\n' "$now"))
  [ -z "$new" ] && pass "nothing pulled from a registry" || fail "images pulled since up: $(echo "$new" | tr '\n' ' ')"
}

# Statistics of each proxy, one value per proxy: summed they would hide one
# over its own limit.
per_proxy() { # series-regex
  local p
  for p in "${metric_ports[@]}"; do
    curl -sf --max-time 10 --retry 2 --retry-all-errors "http://127.0.0.1:$p/stats/prometheus" \
      | awk -v re="$1" '$0 ~ re { t += $NF; n++ } END { if (n) print t; else print "x" }'
  done
}
summed() { # series-regex
  per_proxy "$1" | awk '$1 == "x" { bad = 1 } { t += $1 } END { if (bad) print "x"; else print t }'
}
too_large() { summed '_downstream_rq_too_large[{]envoy_http_conn_manager_prefix="infra"[}]'; }

# docs/design/controlplane.md, "Limits": a route keeps the connection's 32 KiB
# for request bodies; the module raises one stream's limit while it holds that
# stream's body, within its memory ceiling (a tenth of the container's limit).
cmd_bodies() {
  start_client
  open_metrics
  local run n got len t0 t1
  run=$(date +%s)

  # (a) Bodies over the route's 32 KiB, up to past the inspection limit,
  # arrive whole and are not refused for size by the proxy.
  t0=$(too_large)
  for n in 33792 102400 524288 1048575 1048576 1048577 3145728; do
    head -c "$n" /dev/zero | tr '\0' 'a' >"$bd/body-$n"
    read -r got len < <(docker exec "$client" curl -s -o /dev/null -D - --max-time 30 "${browser[@]}" \
      -H 'Content-Type: application/octet-stream' --data-binary @"$bd/body-$n" "$gw/b/$run/$n" \
      | tr -d '\r' | awk '/^HTTP\// { s = $2 } tolower($1) == "x-bench-request-bytes:" { l = $2 } END { print s, l }')
    if [ "$got" = 200 ] && [ "$len" = "$n" ]; then pass "bodies $n bytes arrive whole"
    else fail "bodies $n bytes: status ${got:-none}, backend read ${len:-nothing}"; fi
  done
  t1=$(too_large)
  [[ "$t0" =~ ^[0-9]+$ && "$t1" =~ ^[0-9]+$ ]] && [ "$t0" = "$t1" ] \
    && pass "no body refused for the buffer limit" || fail "refused for the buffer limit: $t0 -> $t1"

  # (b) A backend that refuses connections: the route retries on connect
  # failures, and a body over 32 KiB is not kept for that retry.
  "${kc[@]}" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata: { name: dead, namespace: $app }
spec:
  selector: { app: web }
  ports: [{ port: 80, targetPort: 9999 }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: dead, namespace: $app }
spec:
  parentRefs: [{ name: edge, namespace: infra }]
  hostnames: ["dead.example.com"]
  rules:
    - backendRefs: [{ name: dead, port: 80 }]
YAML
  local ab0 ab1 codes ok=""
  for _ in $(seq 1 60); do
    [ "$(docker exec "$client" curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H 'Host: dead.example.com' -A Mozilla/5.0 "$gw/")" = 503 ] && { ok=1; break; }
    sleep 2
  done
  if [ -z "$ok" ]; then
    fail "bodies: the dead route never answered 503"
  else
    ab0=$(summed '^envoy_cluster_retry_or_shadow_abandoned[{]envoy_cluster_name="infra_edge__gate2-app_dead_80"[}]')
    codes=$(docker exec "$client" sh -c "for i in \$(seq 1 20); do curl -s -o /dev/null -w '%{http_code}\n' --max-time 30 -H 'Host: dead.example.com' -A Mozilla/5.0 -H 'Content-Type: application/octet-stream' --data-binary @$bd/body-1048576 $gw/b/$run/dead/\$i & done; wait" | sort | uniq -c | awk '{ printf "%s%s x%s", sep, $2, $1; sep = ", " }')
    ab1=$(summed '^envoy_cluster_retry_or_shadow_abandoned[{]envoy_cluster_name="infra_edge__gate2-app_dead_80"[}]')
    [ "$codes" = "503 x20" ] \
      && pass "bodies: a dead backend answers 503 ($codes)" || fail "bodies: dead backend answered $codes"
    if [[ "$ab0" =~ ^[0-9]+$ && "$ab1" =~ ^[0-9]+$ ]] && [ "$((ab1 - ab0))" -ge 20 ]; then
      pass "bodies: no body over 32 KiB kept for a retry ($ab0 -> $ab1 abandoned)"
    else
      fail "bodies: retry buffering not given up ($ab0 -> $ab1)"
    fi
  fi
  "${kc[@]}" -n "$app" delete httproute dead --ignore-not-found >/dev/null
  "${kc[@]}" -n "$app" delete service dead --ignore-not-found >/dev/null

  # (c) Many slow uploads on a route inspecting 16 MiB: each proxy stays near
  # twice its module ceiling plus its connections, nowhere near connections
  # times the inspection limit.
  local conns=100 limit bound
  "${kc[@]}" apply -f - >/dev/null <<YAML
apiVersion: mxwaf.matrixplus.io/v1alpha1
kind: WAFPolicy
metadata: { name: gate2-soak, namespace: $app }
spec:
  targetRef: { group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop }
  mode: Block
  inspectBodyBytes: 16777216
  maxBodyBytes: 33554432
YAML
  sleep 20
  head -c $((15 << 20)) /dev/zero | tr '\0' 'a' >"$bd/body-soak"
  docker exec -d "$client" sh -c "for i in \$(seq 1 $conns); do curl -s -o /dev/null --max-time 120 --limit-rate 1M -X POST -H 'Host: $host' -A Mozilla/5.0 -H 'Content-Type: application/octet-stream' -T $bd/body-soak $gw/b/$run/soak/\$i & done; wait"
  sleep 15
  limit=$("${kc[@]}" -n "$ns" get "$(head -1 <<<"$proxies")" -o json \
    | jq -r '.spec.containers[] | select(.name == "envoy") | .resources.limits.memory')
  case "$limit" in
    *Gi) limit=$(( ${limit%Gi} << 30 )) ;;
    *Mi) limit=$(( ${limit%Mi} << 20 )) ;;
    *Ki) limit=$(( ${limit%Ki} << 10 )) ;;
  esac
  [[ "$limit" =~ ^[0-9]+$ ]] || { fail "bodies: the proxy's memory limit is unreadable ($limit)"; return; }
  # Twice the module's ceiling, every connection at 640 KiB, 128 MiB besides.
  bound=$(( 2 * limit / 10 + conns * (640 << 10) + (128 << 20) ))
  local each worst=0
  for each in $(per_proxy '^envoy_server_memory_allocated'); do
    [[ "$each" =~ ^[0-9]+$ ]] || { worst=x; break; }
    [ "$each" -gt "$worst" ] && worst=$each
  done
  docker exec "$client" sh -c 'kill $(pidof curl) 2>/dev/null' || true
  "${kc[@]}" -n "$app" delete wafpolicy gate2-soak --ignore-not-found >/dev/null
  if [[ "$worst" =~ ^[0-9]+$ ]] && [ "$worst" -le "$bound" ]; then
    pass "bodies: $conns slow 15 MiB uploads, proxy memory $((worst >> 20)) MiB within $((bound >> 20)) MiB (unbounded would be about $((conns * 15 * 2)) MiB)"
  else
    fail "bodies: proxy memory ${worst} over the bound $((bound >> 20)) MiB"
  fi
}

cmd_down() { kind delete cluster --name "$cluster"; }

# Reaching the end is part of passing. No "&&" after the case: errexit is
# suspended on the left of "&&", in every function called from there.
finished=""
case "${1:-}" in
  up) cmd_up ;;
  install) cmd_install ;;
  check) cmd_check; no_pulls ;;
  lifecycle) cmd_lifecycle; no_pulls ;;
  bodies) cmd_bodies ;;
  failure) cmd_failure ;;
  down) cmd_down ;;
  all) cmd_up; cmd_install; cmd_check; cmd_bodies; cmd_failure; cmd_lifecycle; no_pulls ;;
  *) sed -n '2,30p' "$0"; exit 2 ;;
esac
finished=1
[ -n "$finished" ] || fail "the run stopped before its end"
log "failures: $fails"
[ "$fails" = 0 ]
