#!/usr/bin/env bash
# Builds the gateway, starts it in a local Kubernetes cluster next to the Core
# Rule Set's test backend, and runs the rule set's own regression tool
# against it. See README.md in this directory.
#
#   deploy/local/e2e.sh build       build the images; MXWAF_E2E_ENVOY=FILE
#                                   starts the gateway with FILE instead of
#                                   envoy.yaml (one exported by the control
#                                   plane, say)
#   deploy/local/e2e.sh run [args]  start the pod and run go-ftw to the end;
#                                   extra arguments are passed on to it
#   deploy/local/e2e.sh log         print the gateway's log
#   deploy/local/e2e.sh down        delete the namespace
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
# Refuses to touch whatever cluster happens to be current: the context is
# named, and everything stays in one namespace.
context="${MXWAF_E2E_CONTEXT:-docker-desktop}"
namespace=mxwaf-test
kube=(kubectl --context "$context" --namespace "$namespace")

case "${1:-}" in
  build)
    crs="${MXWAF_CRS_DIR:-$root/third_party/coreruleset}"
    if [ ! -d "$crs/rules" ]; then
      echo "e2e: no rule set at $crs; run scripts/fetch-crs.sh" >&2
      exit 1
    fi
    docker build -f "$root/deploy/Dockerfile" --target gateway \
      --build-arg VERSION="$(cat "$root/VERSION")" \
      --build-context "crs=$crs" -t mxwaf-gateway:e2e "$root"
    config=deploy/local/envoy.yaml
    if [ -n "${MXWAF_E2E_ENVOY:-}" ]; then
      # Copied into the build context under a name git ignores.
      cp "$MXWAF_E2E_ENVOY" "$root/deploy/local/envoy.local.yaml"
      config=deploy/local/envoy.local.yaml
    fi
    for target in gateway runner; do
      name=mxwaf-gateway-e2e
      [ "$target" = runner ] && name=mxwaf-ftw-e2e
      docker build -f "$root/deploy/local/Dockerfile" --target "e2e-$target" \
        --build-arg "ENVOY_CONFIG=$config" \
        --build-context "crs=$crs" -t "$name:local" "$root"
    done
    ;;
  run)
    shift
    kubectl --context "$context" create namespace "$namespace" \
      --dry-run=client -o yaml | kubectl --context "$context" apply -f - >/dev/null
    # A pod cannot be rerun or given new images in place, so it is made anew.
    "${kube[@]}" delete pod e2e --ignore-not-found --wait >/dev/null
    "${kube[@]}" create configmap ftw-args --from-literal=args="$*" \
      --dry-run=client -o yaml | "${kube[@]}" apply -f - >/dev/null
    kubectl --context "$context" apply -f "$root/deploy/local/e2e.yaml" >/dev/null
    # The tool is the runner container's only process: its end is the end of
    # the run, and its exit code is the result.
    state='{.status.containerStatuses[?(@.name=="runner")].state.terminated.exitCode}'
    code=""
    for _ in $(seq 1 900); do
      code="$("${kube[@]}" get pod e2e -o jsonpath="$state")"
      [ -n "$code" ] && break
      sleep 2
    done
    "${kube[@]}" logs e2e -c runner
    if [ -z "$code" ]; then
      echo "e2e: the run did not finish in time" >&2
      exit 1
    fi
    exit "$code"
    ;;
  log)
    "${kube[@]}" logs e2e -c gateway-log
    ;;
  down)
    kubectl --context "$context" delete namespace "$namespace" --ignore-not-found
    ;;
  *)
    sed -n '2,14p' "$0" >&2
    exit 2
    ;;
esac
