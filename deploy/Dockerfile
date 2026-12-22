# The mxwaf gateway: upstream Envoy with the mxwaf module next to it.
# mxwaf 网关：上游 Envoy，旁边放着 mxwaf 模块。
#
#   scripts/fetch-crs.sh
#   docker build -f deploy/Dockerfile --target gateway \
#     --build-context crs=third_party/coreruleset \
#     --build-arg VERSION="$(cat VERSION)" -t mxwaf-gateway .
#
# The image carries the OWASP Core Rule Set at the version scripts/fetch-crs.sh
# pins (Apache-2.0, its licence next to it), under /etc/mxwaf/crs/:
# crs-setup.conf and the rules/ directory. A configuration names them there.
# Their inventory is inventory.json beside them.
# 镜像自带 scripts/fetch-crs.sh 钉住版本的 OWASP 核心规则集（Apache-2.0，许可证
# 随附），放在 /etc/mxwaf/crs/：crs-setup.conf 与 rules/ 目录，配置按这个路径引用。
#
# The module must be built against the same Envoy release that loads it; the
# version here and the SDK revision in crates/envoy-module/Cargo.toml move
# together.
# 模块必须针对加载它的那个 Envoy 版本构建；这里的版本与
# crates/envoy-module/Cargo.toml 里 SDK 的提交要一起改。

# 1.39.6 rather than 1.39.5: the CA bundle of 1.39.5 trusts compromised
# eMudhra intermediates (Envoy Gateway v1.9.3 release notes). The module's
# SDK is pinned to the v1.39.6 tag's commit to match.
# 用 1.39.6 而不是 1.39.5：1.39.5 的 CA 包信任已失陷的 eMudhra 中间证书（见
# Envoy Gateway v1.9.3 发布说明）。模块的 SDK 同样钉在 v1.39.6 标签的提交。
ARG ENVOY_IMAGE=envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed
ARG RUST_IMAGE=rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6

FROM ${RUST_IMAGE} AS rust

# Built on the Envoy image itself, so the module links against the very C
# library it will be loaded with. Only the toolchain comes from the Rust image.
FROM ${ENVOY_IMAGE} AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates clang gcc git libc6-dev libclang-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates crates
# The rule set at the paths the gateway has it, so that the inventory names
# those paths and their digests.
COPY --from=crs crs-setup.conf.example /etc/mxwaf/crs/crs-setup.conf
COPY deploy/crs/mxwaf-setup.conf /etc/mxwaf/crs/mxwaf-setup.conf
COPY --from=crs rules /etc/mxwaf/crs/rules
COPY deploy/crs/mxwaf-defaults.conf /etc/mxwaf/crs/mxwaf-defaults.conf
# The target directory is a cache shared by every build, and cargo decides
# what is stale by modification time: sources copied in from another checkout
# can be older than what the cache holds, and an old module would ship. So
# this repository's sources are made newer than anything in it first;
# dependencies still come from the cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    find crates -type f -exec touch {} + \
    && cargo build --release --locked -p mxwaf-envoy-module -p mxwaf-rules -p mxwaf-probe \
    && cp target/release/libmxwaf_envoy_module.so /libmxwaf.so \
    && cp target/release/mxwaf-probe /mxwaf-probe \
    && target/release/mxwaf-rules inventory /etc/mxwaf/crs/crs-setup.conf /etc/mxwaf/crs/mxwaf-setup.conf /etc/mxwaf/crs/rules /etc/mxwaf/crs/mxwaf-defaults.conf > /inventory.json \
    && target/release/mxwaf-rules inventory /etc/mxwaf/crs/crs-setup.conf /etc/mxwaf/crs/rules > /inventory-crs-only.json

FROM ${ENVOY_IMAGE} AS gateway
COPY --from=build /libmxwaf.so /usr/local/lib/mxwaf/libmxwaf.so
# The readiness probe, run by the kubelet in this container: it asks the
# admin socket for /ready (crates/probe). Built in the stage above, on this
# same image, so for its architecture and against its C library; std only.
COPY --from=build /mxwaf-probe /usr/local/bin/mxwaf-probe
# Only what a configuration loads, and the licence it comes under.
COPY --from=crs crs-setup.conf.example /etc/mxwaf/crs/crs-setup.conf
COPY deploy/crs/mxwaf-setup.conf /etc/mxwaf/crs/mxwaf-setup.conf
COPY --from=crs rules /etc/mxwaf/crs/rules
COPY --from=crs LICENSE /etc/mxwaf/crs/LICENSE
# What those rules are, for whoever writes policies (docs/design/rule-inventory.md).
# Two inventories, one per layout a configuration loads: the default, with
# mxwaf's setup before the rule set and the cookie exclusions after it,
# and the rule set alone. A
# consumer takes the one whose sources match its `rules` lines exactly.
COPY --from=build /inventory.json /etc/mxwaf/crs/inventory.json
COPY --from=build /inventory-crs-only.json /etc/mxwaf/crs/inventory-crs-only.json
COPY deploy/crs/mxwaf-defaults.conf /etc/mxwaf/crs/mxwaf-defaults.conf
# Envoy resolves the module name `mxwaf` to `libmxwaf.so` in this directory.
ENV ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/local/lib/mxwaf
# Pass --build-arg VERSION="$(cat VERSION)"; left out, the image says `dev`.
ARG VERSION=dev
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/matrixplusio/mxwaf" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
