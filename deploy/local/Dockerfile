# Images for the local end-to-end run; see README.md in this directory.
# 本地端到端测试用的镜像，见本目录的 README.md。
#
# Build context `crs` is a checkout of the Core Rule Set at the pinned commit
# (scripts/fetch-crs.sh); `gateway` is the image built from deploy/Dockerfile.

ARG GATEWAY_IMAGE=mxwaf-gateway:e2e
# The Envoy configuration the gateway starts with; e2e.sh points it at
# another file with MXWAF_E2E_ENVOY.
ARG ENVOY_CONFIG=deploy/local/envoy.yaml
ARG FTW_IMAGE=ghcr.io/coreruleset/go-ftw:2.3.0@sha256:5e449b0e2fd8dc2574475eddc41727040704c40bc479e736fa196da8430546b5

FROM ${FTW_IMAGE} AS ftw

# The gateway image carries the rule set already.
FROM ${GATEWAY_IMAGE} AS e2e-gateway
ARG ENVOY_CONFIG
COPY deploy/local/marker.conf /etc/mxwaf/e2e/marker.conf
COPY ${ENVOY_CONFIG} /etc/mxwaf/envoy.yaml

# The runner needs a shell to stay alive in the pod; the upstream tool image
# has none, so its binary is carried over to the gateway's base.
FROM ${GATEWAY_IMAGE} AS e2e-runner
COPY --from=ftw /ftw /usr/local/bin/ftw
COPY --from=crs tests/regression/tests /e2e/tests
COPY deploy/local/ftw.yaml /e2e/.ftw.yaml
COPY deploy/local/overrides.yaml /e2e/overrides.yaml
WORKDIR /e2e
