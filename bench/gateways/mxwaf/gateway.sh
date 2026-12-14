# mxwaf, WAF off and on. Sourced by run.sh inside the gateway's subshell.
# shellcheck shell=bash
#
# mxwaf is not installed by the benchmark: one control plane serves a cluster
# (docs/design/provisioning.md), so the installed release is used. Proxy
# parameters (resources, worker threads) come only from the chart's values,
# for every Gateway of the installation, so the run upgrades the release with
# the benchmark's resources and rolls it back to the revision it found.
# Proxies run in the release's namespace, not in bench-mxwaf: the Gateway and
# its policies are in bench-mxwaf.
#
# Access logs, tracing, compression, the PROXY protocol and the autoscaler
# are set off for the run whatever the release has (they apply to every
# Gateway of the installation, so the release's other Gateways run without
# them until the rollback). Security events go to the events output, which
# stays as installed. Graceful shutdown stays as installed: the upgrade rolls
# the proxies through their drain, so in-flight requests are not cut.

: "${MXWAF_RELEASE:=mxwaf}"
: "${MXWAF_NAMESPACE:=mxwaf}"
export MXWAF_NAMESPACE
GW_CLASS=mxwaf-bench
GW_WAF=yes
HERE="$BENCH_DIR/gateways/mxwaf"

gw_install() {
  local installed want rev
  installed="$(h -n "$MXWAF_NAMESPACE" list --filter "^${MXWAF_RELEASE}\$" -o json | jq -r '.[0].chart // empty')"
  want="mxwaf-$(cat "$ROOT/VERSION")"
  [ -n "$installed" ] || die "no release $MXWAF_RELEASE in $MXWAF_NAMESPACE"
  # The upgrade uses this checkout's chart; a different version would change
  # more than the benchmark's values.
  [ "$installed" = "$want" ] || die "installed chart $installed is not this checkout's $want"
  rev="$(h -n "$MXWAF_NAMESPACE" history "$MXWAF_RELEASE" -o json | jq -r 'max_by(.revision).revision')"
  printf '%s\n' "$rev" > "$RUN_DIR/meta/mxwaf-revision"
  ( umask 077; h -n "$MXWAF_NAMESPACE" get values "$MXWAF_RELEASE" -o json > "$RUN_DIR/secrets/mxwaf-values-before.json" )
  ( umask 077; jq --arg cpu "$DATAPLANE_CPU" --arg mem "$DATAPLANE_MEMORY" --argjson workers "$WORKERS" '
      .gateway.resources = {requests: {cpu: $cpu, memory: $mem}, limits: {cpu: $cpu, memory: $mem}}
      | .gateway.concurrency = $workers
      | .gateway.accessLog.enabled = false
      | .gateway.tracing.enabled = false
      | .gateway.compression.enabled = false
      | .gateway.proxyProtocol.enabled = false
      | .gateway.autoscaling.enabled = false
      | .gatewayClass.parameterConfigMaps = ((.gatewayClass.parameterConfigMaps // []) + ["mxwaf-bench-parameters"] | unique)
      | if $edge != "" then .gateway.replicas = ($edge | tonumber) else . end' --arg edge "${MXWAF_EDGE_REPLICAS:-}" \
      "$RUN_DIR/secrets/mxwaf-values-before.json" > "$RUN_DIR/secrets/mxwaf-values-bench.json" )
  # MXWAF_EDGE_REPLICAS: the installation's other Gateways' proxies (the
  # resident ones) run this many replicas during the benchmark, to make room on
  # the node; the rollback restores them. Recorded for the report.
  if [ -n "${MXWAF_EDGE_REPLICAS:-}" ]; then
    jq -n --argjson before "$(jq '.gateway.replicas // "chart default"' "$RUN_DIR/secrets/mxwaf-values-before.json")" \
      --arg during "$MXWAF_EDGE_REPLICAS" --arg at "$(date '+%Y-%m-%dT%H:%M:%S%z')" \
      '{other_gateways_replicas_before: $before, during_benchmark: ($during | tonumber), set_at: $at, restored_by: "helm rollback"}' \
      > "$RUN_DIR/meta/mxwaf-edge-replicas.json"
  fi
  apply_tpl "$HERE/class.yaml"
  h -n "$MXWAF_NAMESPACE" upgrade "$MXWAF_RELEASE" "$ROOT/deploy/helm/mxwaf" \
    -f "$RUN_DIR/secrets/mxwaf-values-bench.json" --wait --timeout 10m >&2 || die "helm upgrade failed"
  # RUN_WAF=on: the whole run with the WAF blocking (the core scenarios with
  # the WAF on); otherwise off, and the waf scenarios turn it on themselves.
  if [ "${RUN_WAF:-off}" = on ]; then apply_tpl "$HERE/waf-on.yaml"; else apply_tpl "$HERE/waf-off.yaml"; fi
}

gw_uninstall() {
  k -n "$GW_NS" delete gateway "$GW_NAME" --ignore-not-found --wait=true >&2
  delete_tpl "$HERE/class.yaml"
  if [ -s "$RUN_DIR/meta/mxwaf-revision" ]; then
    h -n "$MXWAF_NAMESPACE" rollback "$MXWAF_RELEASE" "$(cat "$RUN_DIR/meta/mxwaf-revision")" --wait --timeout 10m >&2 \
      || log "mxwaf: rollback failed; restore $RUN_DIR/secrets/mxwaf-values-before.json by hand"
  fi
}

# The Gateway's proxies carry its namespace/name in this annotation.
gw_dataplane_pods() {
  k -n "$MXWAF_NAMESPACE" get pods -o json | jq -r --arg ref "$GW_NS/$GW_NAME" \
    '.items[] | select(.metadata.annotations["mxwaf.matrixplus.io/gateway-ref"] == $ref) | "\(.metadata.namespace)/\(.metadata.name)"'
}

gw_waf_on() { apply_tpl "$HERE/waf-on.yaml"; }
gw_waf_off() { apply_tpl "$HERE/waf-off.yaml"; }

gw_session_on() { apply_tpl "$HERE/session.yaml"; }
gw_session_off() { delete_tpl "$HERE/session.yaml"; }
GW_SESSION_KIND=backendpolicies.mxwaf.matrixplus.io
