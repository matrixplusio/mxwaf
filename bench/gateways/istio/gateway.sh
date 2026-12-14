# Istio ingress gateway (Gateway API automated deployment), plus Coraza
# (coraza-proxy-wasm, with CRS v4.30.0 inlined) as a WasmPlugin for the WAF
# scenario.
# shellcheck shell=bash
#
# Charts: istio/base (Istio's own CRDs, as templates: no Gateway API CRDs; the
# chart has no crds/ directory, so --skip-crds changes nothing there) and
# istio/istiod. The gateway Deployment is made by istiod from the Gateway and
# the ConfigMap its infrastructure.parametersRef names.
ISTIO_VERSION=1.31.3
# The repository named by https://istio.io/latest/docs/setup/install/helm/.
ISTIO_REPO=https://blob.istio.io/istio-release/charts
ISTIO_NS=istio-system
GW_CLASS=istio
GW_WAF=yes
# Coraza with CRS v4.30.0 inlined: the WAF scenario also checks it was loaded.
GW_CORAZA=yes
# istiod makes the GatewayClasses istio and istio-remote itself.
GW_CLASS_CONTROLLER_PREFIX=istio.io/
GW_INFRA='  infrastructure:
    parametersRef: { group: "", kind: ConfigMap, name: bench-gateway-params }'
HERE="$BENCH_DIR/gateways/istio"

gw_install() {
  local base istiod
  base="$(chart_pull istio-base base "$ISTIO_VERSION" "$ISTIO_REPO")"
  istiod="$(chart_pull istio-istiod istiod "$ISTIO_VERSION" "$ISTIO_REPO")"
  # Istio's CRDs are templates of the base chart: checked like everything
  # else, then installed and removed with the release.
  helm_guarded istio-base "$base" "$ISTIO_NS" -f "$HERE/values-base.yaml"
  python3 -I "$BENCH_DIR/lib/manifests.py" crd-names "$RUN_DIR/rendered/istio-base.yaml" > "$RUN_DIR/meta/$GW_ID.vendor-crds.txt"
  helm_guarded istio-istiod "$istiod" "$ISTIO_NS" -f "$HERE/values-istiod.yaml" \
    --set "meshConfig.defaultConfig.concurrency=$WORKERS"
  apply_tpl "$HERE/gateway-params.yaml"
}

gw_uninstall() {
  k -n "$GW_NS" delete wasmplugin coraza --ignore-not-found >&2
  k -n "$GW_NS" delete gateway "$GW_NAME" --ignore-not-found --wait=true >&2
  h -n "$ISTIO_NS" uninstall istio-istiod --wait >&2
  h -n "$ISTIO_NS" uninstall istio-base --wait >&2
  k delete namespace "$ISTIO_NS" --ignore-not-found --wait=true >&2
}

gw_dataplane_pods() {
  k -n "$GW_NS" get pods -l "gateway.networking.k8s.io/gateway-name=$GW_NAME" \
    -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
}

gw_waf_on() { apply_coraza_tpl "$HERE/coraza-wasmplugin.yaml"; }
gw_waf_off() { k -n "$GW_NS" delete wasmplugin coraza --ignore-not-found --wait=true >&2; }

gw_session_on() { apply_tpl "$HERE/session.yaml"; }
gw_session_off() { delete_tpl "$HERE/session.yaml"; }
GW_SESSION_KIND=destinationrules.networking.istio.io
