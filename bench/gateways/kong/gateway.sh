# Kong OSS: Kong Operator (Gateway API 1.0-1.6) with the OSS data plane image
# kong:3.9.4. The Kong Ingress Controller 3.5 line supports Gateway API only up
# to 1.3, so it is not used. No WAF in Kong OSS: the WAF scenario is skipped.
# shellcheck shell=bash
#
# Not run yet: Kong Operator's documented examples use the enterprise image
# kong/kong-gateway; whether it runs the OSS image as configured here is
# unverified. Run `bench/run.sh -g kong -s http1` once before a full run.
#
# CRDs: the kong-operator chart has three CRD subcharts. gwapi-standard-crds
# (Gateway API 1.6.2, on by default) and gwapi-experimental-crds keep their
# CRDs in crds/: both are off and --skip-crds skips them anyway. ko-crds
# (Kong's own, *.konghq.com) renders them as templates with
# helm.sh/resource-policy: keep, so helm installs them with the release and
# leaves them on uninstall; their names are recorded and removed afterwards.
KO_CHART_VERSION=1.4.3
KO_REPO=https://charts.konghq.com
KO_NS=kong-system
GW_CLASS=bench-kong
GW_WAF=no
HERE="$BENCH_DIR/gateways/kong"
: "${KONG_IMAGE:=docker.io/library/kong:3.9.4@sha256:ad6cc0c8cca5b66b3cdab3bde7bc7ca973d4d820dd2c6651a7e3042f5428a76a}"
export KONG_IMAGE
RENDER_VARS="$RENDER_VARS \${KONG_IMAGE}"

gw_install() {
  local chart
  chart="$(chart_pull kong-operator kong-operator "$KO_CHART_VERSION" "$KO_REPO")"
  helm_guarded ko "$chart" "$KO_NS" -f "$HERE/values.yaml"
  # Kong's controller reads only Secrets labelled konghq.com/secret=true;
  # without the label the listener serves Kong's default certificate and
  # every client verifying the run's CA fails (seen in the first run).
  # Not run yet with the label.
  # Retried: the operator's validating webhook for Secrets may not answer yet
  # right after its install.
  local i
  for (( i = 0; i < 30; i++ )); do
    k -n "$GW_NS" label secret bench-tls konghq.com/secret=true --overwrite >&2 && break
    sleep 2
  done
  [ "$(k -n "$GW_NS" get secret bench-tls -o jsonpath='{.metadata.labels.konghq\.com/secret}')" = true ] \
    || die "could not label the TLS Secret for Kong"
  python3 -I "$BENCH_DIR/lib/manifests.py" crd-names "$RUN_DIR/rendered/ko.yaml" > "$RUN_DIR/meta/$GW_ID.vendor-crds.txt"
  apply_tpl "$HERE/class.yaml"
}

gw_uninstall() {
  k -n "$GW_NS" delete gateway "$GW_NAME" --ignore-not-found --wait=true >&2
  delete_tpl "$HERE/class.yaml"
  h -n "$KO_NS" uninstall ko --wait >&2
  k delete namespace "$KO_NS" --ignore-not-found --wait=true >&2
}

# The operator's data plane Pods run in the Gateway's namespace; the proxy
# container is named "proxy".
gw_dataplane_pods() {
  k -n "$GW_NS" get pods -o json | jq -r \
    '.items[] | select(any(.spec.containers[]; .name == "proxy")) | "\(.metadata.namespace)/\(.metadata.name)"'
}

gw_waf_on() { return 1; }
gw_waf_off() { return 0; }

gw_session_on() {
  apply_tpl "$HERE/session.yaml"
  k -n bench-demo annotate service release-both konghq.com/upstream-policy=release-session --overwrite >&2
}
gw_session_off() {
  k -n bench-demo annotate service release-both konghq.com/upstream-policy- >&2 || true
  delete_tpl "$HERE/session.yaml"
}
GW_SESSION_KIND=kongupstreampolicies.configuration.konghq.com
