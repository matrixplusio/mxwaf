# Envoy Gateway. No WAF in this comparison.
# shellcheck shell=bash
#
# CRDs: gateway-helm's crds subchart (condition crds.enabled) would install
# Gateway API v1.6.1 *experimental* CRDs and the admission policy
# safe-upgrades.gateway.networking.k8s.io. Both are off: crds.enabled=false
# and --skip-crds. Envoy Gateway's own CRDs (gateway.envoyproxy.io) come from
# gateway-crds-helm rendered with crds.gatewayAPI.enabled=false and
# crds.envoyGateway.enabled=true, the method of
# https://gateway.envoyproxy.io/docs/install/install-helm/.
EG_VERSION=v1.9.3
EG_NS=envoy-gateway-system
GW_CLASS=bench-envoy-gateway
GW_WAF=no
# The class is ours (class.yaml); any other one the controller made is not.
GW_CLASS_CONTROLLER_PREFIX=gateway.envoyproxy.io/
HERE="$BENCH_DIR/gateways/envoy-gateway"

gw_install() {
  local crds chart
  crds="$(chart_pull eg-crds oci://docker.io/envoyproxy/gateway-crds-helm "$EG_VERSION")"
  chart="$(chart_pull eg oci://docker.io/envoyproxy/gateway-helm "$EG_VERSION")"
  h template eg-crds "$crds" --set crds.gatewayAPI.enabled=false --set crds.envoyGateway.enabled=true \
    > "$RUN_DIR/rendered/eg-crds.yaml" || die "cannot render Envoy Gateway CRDs"
  vendor_crds_apply "$RUN_DIR/rendered/eg-crds.yaml"
  helm_guarded eg "$chart" "$EG_NS" -f "$HERE/values.yaml"
  apply_tpl "$HERE/class.yaml"
}

gw_uninstall() {
  k -n "$GW_NS" delete gateway "$GW_NAME" --ignore-not-found --wait=true >&2
  delete_tpl "$HERE/class.yaml"
  h -n "$EG_NS" uninstall eg --wait >&2
  k delete namespace "$EG_NS" --ignore-not-found --wait=true >&2
}

# Envoy Gateway runs a Gateway's proxies in its own namespace, labelled with
# the owning Gateway.
gw_dataplane_pods() {
  k -n "$EG_NS" get pods \
    -l "gateway.envoyproxy.io/owning-gateway-name=$GW_NAME,gateway.envoyproxy.io/owning-gateway-namespace=$GW_NS" \
    -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
}

gw_waf_on() { return 1; }
gw_waf_off() { return 0; }

gw_session_on() { apply_tpl "$HERE/session.yaml"; }
gw_session_off() { delete_tpl "$HERE/session.yaml"; }

# TUNED=1: the documented change for many connections (tuned.yaml).
gw_tuned_apply() { apply_tpl "$HERE/tuned.yaml"; }
GW_SESSION_KIND=backendtrafficpolicies.gateway.envoyproxy.io
