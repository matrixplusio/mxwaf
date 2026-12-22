# The gateway's native parts for a Linux host (docs/design/host.md): the WAF
# module, built on Rocky Linux 9 itself so that it links against the C
# library the host has (glibc 2.34), the rule tools, and upstream Envoy.
# 主机版网关的本机部分：在 Rocky Linux 9 上编 WAF 模块（链接主机同版本的
# glibc 2.34）、规则工具，加上游 Envoy。
#
#   scripts/fetch-crs.sh
#   docker buildx build --platform linux/amd64 -f deploy/host/Dockerfile \
#     --build-context crs=third_party/coreruleset \
#     --output type=local,dest=out/host-amd64 .
#
# Build each architecture natively: under QEMU user emulation (an amd64
# build on an arm64 machine without Rosetta) rustc itself crashes.
#
# The Envoy release and the module's SDK revision move together, as in
# deploy/Dockerfile; the images here are the same, pinned by digest.

ARG ROCKY_IMAGE=rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4
ARG ENVOY_IMAGE=envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed
ARG RUST_IMAGE=rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6

FROM ${RUST_IMAGE} AS rust
FROM ${ENVOY_IMAGE} AS envoy

# Only the toolchain comes from the Rust image; the C library and linker are
# the host system's.
FROM ${ROCKY_IMAGE} AS build
RUN dnf install -y --setopt=install_weak_deps=False gcc clang clang-devel git glibc-devel \
    && dnf clean all
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates crates
# The rule set where the host installs it, so that the inventory names those
# paths.
COPY --from=crs crs-setup.conf.example /opt/mxwaf/current/share/crs/crs-setup.conf
COPY deploy/crs/mxwaf-setup.conf /opt/mxwaf/current/share/crs/mxwaf-setup.conf
COPY --from=crs rules /opt/mxwaf/current/share/crs/rules
COPY deploy/crs/mxwaf-defaults.conf /opt/mxwaf/current/share/crs/mxwaf-defaults.conf
# A cache of its own: the gateway image's is built for another C library.
RUN --mount=type=cache,id=host-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=host-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=host-target,target=/src/target \
    find crates -type f -exec touch {} + \
    && cargo build --release --locked -p mxwaf-envoy-module -p mxwaf-rules \
    && mkdir -p /out/lib /out/bin /out/share/crs \
    && cp target/release/libmxwaf_envoy_module.so /out/lib/libmxwaf.so \
    && cp target/release/mxwaf-rules /out/bin/mxwaf-rules \
    && C=/opt/mxwaf/current/share/crs \
    && target/release/mxwaf-rules inventory $C/crs-setup.conf $C/mxwaf-setup.conf $C/rules $C/mxwaf-defaults.conf > /out/share/crs/inventory.json \
    && target/release/mxwaf-rules inventory $C/crs-setup.conf $C/rules > /out/share/crs/inventory-crs-only.json

FROM scratch AS out
COPY --from=build /out/ /
COPY --from=envoy /usr/local/bin/envoy /bin/envoy
COPY --from=crs crs-setup.conf.example /share/crs/crs-setup.conf
COPY deploy/crs/mxwaf-setup.conf /share/crs/mxwaf-setup.conf
COPY --from=crs rules /share/crs/rules
COPY --from=crs LICENSE /share/crs/LICENSE
COPY deploy/crs/mxwaf-defaults.conf /share/crs/mxwaf-defaults.conf
