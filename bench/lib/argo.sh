# Borrowing an Argo Rollouts controller already in the cluster, for the
# release-argo scenario. Sourced by scenarios/95-release.sh only.
# shellcheck shell=bash
#
# The benchmark never installs Argo Rollouts and never changes its CRDs. It
# only (1) scales the controller's Deployment from 0 to 1 and back, (2) adds
# the Gateway API plugin to the controller's ConfigMap argo-rollouts-config,
# backed up first and restored to the byte afterwards, and (3) creates a Role
# and RoleBinding in bench-demo for the controller's ServiceAccount. It refuses
# to start when the controller is running (replicas > 0), when Rollouts exist
# outside bench-demo (a woken controller would act on them), when the
# ConfigMap already lists traffic router plugins (merging is left to a human),
# or when the controller is older than the plugin requires.
#
#   ARGO_ROLLOUTS_NAMESPACE / ARGO_ROLLOUTS_DEPLOYMENT  where it is, when the
#   label app.kubernetes.io/name=argo-rollouts does not find exactly one.

ARGO_STATE="$RUN_DIR/meta/argo.state.json"

argo_find() {
  if [ -n "${ARGO_ROLLOUTS_NAMESPACE:-}" ] && [ -n "${ARGO_ROLLOUTS_DEPLOYMENT:-}" ]; then
    printf '%s %s\n' "$ARGO_ROLLOUTS_NAMESPACE" "$ARGO_ROLLOUTS_DEPLOYMENT"
    return 0
  fi
  local found
  found="$(k get deploy -A -l app.kubernetes.io/name=argo-rollouts -o json \
    | jq -r '.items[] | "\(.metadata.namespace) \(.metadata.name)"')" || return 1
  [ "$(printf '%s\n' "$found" | grep -c .)" = 1 ] || { log "argo: found no or several controllers: set ARGO_ROLLOUTS_NAMESPACE and ARGO_ROLLOUTS_DEPLOYMENT"; return 1; }
  printf '%s\n' "$found"
}

argo_borrow() {
  local ns dep json replicas tag arch sum others cm plugins
  read -r ns dep < <(argo_find) || return 1
  [ -n "$ns" ] && [ -n "$dep" ] || return 1
  k get crd rollouts.argoproj.io >/dev/null || { log "argo: the Rollout CRD is not installed"; return 1; }
  json="$(k -n "$ns" get deploy "$dep" -o json)" || return 1
  replicas="$(printf '%s' "$json" | jq -r '.spec.replicas // 1')"
  [ "$replicas" = 0 ] || { log "argo: the controller runs ($replicas replicas); only a stopped one is borrowed"; return 1; }
  # The plugin needs Argo Rollouts 1.10.0 or later (its v0.17.0 release notes).
  tag="$(printf '%s' "$json" | jq -r '.spec.template.spec.containers[0].image' | sed -e 's/@.*//' -e 's/.*://' -e 's/^v//')"
  printf '%s' "$tag" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { log "argo: cannot read a version from the image tag '$tag'"; return 1; }
  [ "$(printf '%s\n%s\n' "$ARGO_MIN_VERSION" "$tag" | sort -V | head -1)" = "$ARGO_MIN_VERSION" ] \
    || { log "argo: controller $tag is older than $ARGO_MIN_VERSION, which plugin $ARGO_PLUGIN_VERSION needs"; return 1; }
  others="$(k get rollouts.argoproj.io -A -o json | jq '[.items[] | select(.metadata.namespace != "bench-demo")] | length')"
  [ "$others" = 0 ] || { log "argo: $others Rollouts outside bench-demo would be acted on; not borrowing"; return 1; }

  if k -n "$ns" get configmap argo-rollouts-config -o json > "$RUN_DIR/meta/argo-config-before.json" 2>/dev/null; then
    cm=yes
    plugins="$(jq -r '.data.trafficRouterPlugins // ""' "$RUN_DIR/meta/argo-config-before.json")"
    [ -z "$plugins" ] || { log "argo: argo-rollouts-config already lists traffic router plugins; not merging"; return 1; }
  else
    cm=no
    rm -f "$RUN_DIR/meta/argo-config-before.json"
  fi
  arch="$(k get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')"
  case "$arch" in
    arm64) sum="$ARGO_PLUGIN_SHA256_ARM64" ;;
    amd64) sum="$ARGO_PLUGIN_SHA256_AMD64" ;;
    *) log "argo: no pinned plugin for $arch"; return 1 ;;
  esac
  jq -n --arg ns "$ns" --arg dep "$dep" --argjson replicas "$replicas" --arg cm "$cm" \
    '{namespace: $ns, deployment: $dep, replicas: $replicas, configmap_existed: $cm}' > "$ARGO_STATE"

  # The controller checks the download against sha256 before loading it.
  plugins="$(printf -- '- name: "argoproj-labs/gatewayAPI"\n  location: "https://github.com/argoproj-labs/rollouts-plugin-trafficrouter-gatewayapi/releases/download/%s/gatewayapi-plugin-linux-%s"\n  sha256: "%s"\n' \
    "$ARGO_PLUGIN_VERSION" "$arch" "$sum")"
  if [ "$cm" = yes ]; then
    k -n "$ns" patch configmap argo-rollouts-config --type merge \
      -p "$(jq -cn --arg p "$plugins" '{data: {trafficRouterPlugins: $p}}')" >&2 || return 1
  else
    k -n "$ns" create configmap argo-rollouts-config --from-literal=trafficRouterPlugins="$plugins" >&2 || return 1
  fi
  ARGO_NS="$ns" ARGO_SA="$(printf '%s' "$json" | jq -r '.spec.template.spec.serviceAccountName // "default"')" \
    apply_tpl "$BENCH_DIR/scenarios/manifests/argo/rbac.yaml"
  k -n "$ns" scale deploy "$dep" --replicas=1 >&2 || return 1
  k -n "$ns" rollout status deploy "$dep" --timeout=300s >&2 || return 1
}

# Undoes argo_borrow, whatever part of it ran; safe to call twice.
argo_return() {
  [ -f "$ARGO_STATE" ] || return 0
  local ns dep replicas cm after
  ns="$(jq -r .namespace "$ARGO_STATE")" dep="$(jq -r .deployment "$ARGO_STATE")"
  replicas="$(jq -r .replicas "$ARGO_STATE")" cm="$(jq -r .configmap_existed "$ARGO_STATE")"
  k -n bench-demo delete rollouts.argoproj.io release-argo --ignore-not-found --wait=true >&2 || true
  delete_tpl "$BENCH_DIR/scenarios/manifests/argo/canary.yaml" || true
  k -n "$ns" scale deploy "$dep" --replicas="$replicas" >&2 || log "argo: could not scale $ns/$dep back to $replicas"
  k -n bench-demo delete role,rolebinding bench-argo-gatewayapi --ignore-not-found >&2 || true
  if [ "$cm" = yes ]; then
    k -n "$ns" patch configmap argo-rollouts-config --type json \
      -p "$(jq -c '[{op: "replace", path: "/data", value: (.data // {})}]' "$RUN_DIR/meta/argo-config-before.json")" >&2 \
      || log "argo: could not restore argo-rollouts-config; backup in meta/argo-config-before.json"
    after="$(k -n "$ns" get configmap argo-rollouts-config -o json | jq -S '.data // {}')"
    [ "$after" = "$(jq -S '.data // {}' "$RUN_DIR/meta/argo-config-before.json")" ] \
      || log "argo: argo-rollouts-config differs from its backup"
  else
    k -n "$ns" delete configmap argo-rollouts-config --ignore-not-found >&2 || true
  fi
  [ "$(k -n "$ns" get deploy "$dep" -o jsonpath='{.spec.replicas}')" = "$replicas" ] \
    || log "argo: $ns/$dep is not back at $replicas replicas"
  rm -f "$ARGO_STATE"
}

# The canary: blue as the stable release, then green rolled out by the
# Rollout's steps under steady load, measured like R1.
argo_canary() {
  local i phase pid t_start
  ARGO_VERSION_ARG=blue apply_tpl "$BENCH_DIR/scenarios/manifests/argo/canary.yaml"
  for (( i = 0; i < 120; i++ )); do
    phase="$(k -n bench-demo get rollouts.argoproj.io release-argo -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    [ "$phase" = Healthy ] && break
    sleep 2
  done
  [ "$phase" = Healthy ] || { log "argo: the Rollout never became Healthy ($phase)"; return 1; }
  wait_version argo.example.com blue || return 1
  rollout_run "$(mid release-argo)" release-argo canary -host argo.example.com -rate "$RELEASE_RATE" \
    -duration 90s -conns 32 &
  pid=$!
  sleep 10
  t_start="$(now_ns)"
  k -n bench-demo patch rollouts.argoproj.io release-argo --type json \
    -p '[{"op":"replace","path":"/spec/template/spec/containers/0/command/6","value":"green"}]' >&2
  wait "$pid" || true
  k -n bench-demo get rollouts.argoproj.io release-argo -o json | jq '{phase: .status.phase, message: .status.message}' \
    > "$RUN_DIR/raw/$(mid release-argo).status.json" || true
  jq --arg t "$t_start" '. + {switch_unix_nano: ($t | tonumber)}' "$RUN_DIR/raw/$(mid release-argo).meta.json" \
    > "$RUN_DIR/raw/$(mid release-argo).meta.tmp" && mv "$RUN_DIR/raw/$(mid release-argo).meta.tmp" "$RUN_DIR/raw/$(mid release-argo).meta.json"
}
