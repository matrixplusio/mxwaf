# Apache APISIX (data plane, chart apisix) driven through Gateway API by
# apisix-ingress-controller 2.x (its own chart: the one bundled in the apisix
# chart is an older 1.3.0). WAF scenario: Coraza (coraza-proxy-wasm) as an
# APISIX Wasm plugin, in an image built by Dockerfile.coraza.
# shellcheck shell=bash
#
# UNVERIFIED as a whole: the values below follow the official install page
# (https://apisix.apache.org/docs/ingress-controller/install/) and the
# charts' values.yaml, but have not been run. Run `bench/run.sh -g apisix -s
# http1` once and check the Gateway is Programmed before a full run.
#
# CRDs: the controller chart renders Gateway API v1.6.0 standard CRDs unless
# crds.gatewayAPI.enabled=false; its crds/ holds the apisix.apache.org CRDs,
# which are applied from the rendered chart by vendor_crds_apply instead.
APISIX_CHART_VERSION=2.18.2
APISIX_IC_CHART_VERSION=1.4.1
APISIX_REPO=https://charts.apiseven.com
GW_CLASS=bench-apisix
GW_WAF=yes
# Coraza with CRS v4.30.0 inlined: the WAF scenario also checks it was loaded.
GW_CORAZA=yes
GW_INFRA='  infrastructure:
    parametersRef: { group: apisix.apache.org, kind: GatewayProxy, name: bench }'
HERE="$BENCH_DIR/gateways/apisix"
: "${APISIX_CORAZA_IMAGE:=mxwaf-bench-apisix-coraza:3.19.0-coraza-0.6.0}"

apisix_keys() {
  # A fresh admin key per run, in a Secret only: the charts' defaults are
  # well-known values, and a key in helm values would sit in the release. The
  # key goes through files, not the command line.
  local d="$RUN_DIR/secrets/apisix"
  ( umask 077; mkdir -p "$d"; openssl rand -hex 24 | tr -d "\n" > "$d/admin"; openssl rand -hex 24 | tr -d "\n" > "$d/viewer"; cp "$d/admin" "$d/key" )
  k -n "$GW_NS" create secret generic apisix-admin-key --from-file="$d/admin" --from-file="$d/viewer" \
    --from-file="$d/key" --dry-run=client -o yaml | k apply --server-side -f - >&2
  rm -rf "$d"
}

gw_install() {
  local dp ic
  dp="$(chart_pull apisix apisix "$APISIX_CHART_VERSION" "$APISIX_REPO")"
  ic="$(chart_pull apisix-ingress-controller apisix-ingress-controller "$APISIX_IC_CHART_VERSION" "$APISIX_REPO")"
  apisix_keys
  h template apisix-ic "$ic" -n "$GW_NS" --include-crds -f "$HERE/values-ic.yaml" > "$RUN_DIR/rendered/apisix-ic-all.yaml" \
    || die "cannot render the APISIX controller"
  vendor_crds_apply "$RUN_DIR/rendered/apisix-ic-all.yaml"
  # The data plane in standalone mode is not ready until the controller has
  # pushed it a configuration, so it is not waited for here.
  HELM_NO_WAIT=1 helm_guarded apisix "$dp" "$GW_NS" -f "$HERE/values.yaml" \
    --set "apisix.nginx.workerProcesses=$WORKERS" \
    --set "resources.requests.cpu=$DATAPLANE_CPU" --set "resources.limits.cpu=$DATAPLANE_CPU" \
    --set "resources.requests.memory=$DATAPLANE_MEMORY" --set "resources.limits.memory=$DATAPLANE_MEMORY"
  helm_guarded apisix-ic "$ic" "$GW_NS" -f "$HERE/values-ic.yaml"
  apply_tpl_ssa "$HERE/class.yaml"
}

gw_uninstall() {
  k -n "$GW_NS" delete gateway "$GW_NAME" --ignore-not-found --wait=true >&2
  delete_tpl "$HERE/class.yaml"
  h -n "$GW_NS" uninstall apisix-ic --wait >&2
  h -n "$GW_NS" uninstall apisix --wait >&2
}

gw_service_addr() { k -n "$GW_NS" get svc apisix-gateway -o jsonpath='{.spec.clusterIP}'; }

gw_dataplane_pods() {
  k -n "$GW_NS" get pods -l app.kubernetes.io/name=apisix \
    -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
}

# The Coraza image replaces the stock one only for the WAF scenario, so that
# every other measurement runs the release image.
gw_waf_on() {
  h -n "$GW_NS" upgrade apisix "$(ls "$RUN_DIR"/charts/apisix/*.tgz)" --reuse-values --skip-crds \
    -f "$HERE/values-waf.yaml" --set "image.repository=${APISIX_CORAZA_IMAGE%:*}" --set "image.tag=${APISIX_CORAZA_IMAGE##*:}" \
    --wait --timeout 10m >&2 || return 1
  apply_coraza_tpl "$HERE/coraza-global.yaml"
}

gw_waf_off() {
  # The same field manager as apply_coraza_tpl, so the plugin it added is
  # removed rather than left behind by a client-side apply.
  apply_tpl_ssa "$HERE/class.yaml"
  h -n "$GW_NS" rollback apisix 1 --wait --timeout 10m >&2
}

gw_session_on() { apply_tpl "$HERE/session.yaml"; }
gw_session_off() { delete_tpl "$HERE/session.yaml"; }
GW_SESSION_KIND=backendtrafficpolicies.apisix.apache.org
