# 控制面镜像。构建目录是 controlplane/：
#   docker build -f Dockerfile --build-context repo=.. .
# Control-plane image. The build context is controlplane/, with the repository
# as "repo": it carries mxwaf-rules, the module's own check of definitions.
#
# 基础镜像按摘要钉死：标签可以被重新指向。升级时一起改标签与摘要。
# Base images are pinned by digest: a tag can be moved. Change both together
# on an upgrade.
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
# The release, from the repository's VERSION file: docker build --build-arg
# VERSION=$(cat ../VERSION). Without it the binaries say "dev".
ARG VERSION=dev
# Static, no cgo: the runtime image has no C library.
RUN LDFLAGS="-buildid= -X github.com/matrixplusio/mxwaf/controlplane/version.Version=${VERSION}" \
 && CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o /out/mxwaf-controlplane ./cmd/mxwaf-controlplane \
 && CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o /out/mxwaf-controlplane-file ./cmd/mxwaf-controlplane-file \
 && CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o /out/mxwaf-render ./cmd/mxwaf-render \
 && CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o /out/mxwaf-challenge ./cmd/mxwaf-challenge \
 && CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o /out/mxwaf-events ./cmd/mxwaf-events \
 && CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o /out/mxwaf-eventstore ./cmd/mxwaf-eventstore

# What --build-context repo=.. replaces. Empty, so that building without it
# fails on the COPY below rather than on an unknown name.
FROM scratch AS repo

# Linked statically like the rest: the runtime image has no C library. Only
# this tool is built, and it has no C dependencies. The target is not in the
# Rust image, so this build needs the network, like the module's.
FROM rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6 AS rules
WORKDIR /src
COPY --from=repo Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY --from=repo crates crates
RUN TARGET="$(uname -m)-unknown-linux-musl" \
 && rustup target add "$TARGET" \
 && cargo build --release --locked -p mxwaf-rules --target "$TARGET" \
 && cp "target/$TARGET/release/mxwaf-rules" /mxwaf-rules

# Install scripts stay off: nothing this build depends on may run at install.
FROM node:22-alpine@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402 AS ui
WORKDIR /src
COPY --from=repo ui .
RUN npm ci --ignore-scripts && npm run build && cp -r dist /ui

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/mxwaf-controlplane /usr/local/bin/mxwaf-controlplane
# File mode, for running from a configuration file without Kubernetes:
# docker run --entrypoint /usr/local/bin/mxwaf-controlplane-file ...
COPY --from=build /out/mxwaf-controlplane-file /usr/local/bin/mxwaf-controlplane-file
# The gateway's init container writes its bootstrap with this, from the same
# code the control plane is tested with.
COPY --from=build /out/mxwaf-render /usr/local/bin/mxwaf-render
# The challenge service, run from the same image by the chart when enabled.
COPY --from=build /out/mxwaf-challenge /usr/local/bin/mxwaf-challenge
# The sidecar delivering a gateway's events to Kafka.
COPY --from=build /out/mxwaf-events /usr/local/bin/mxwaf-events
COPY --from=build /out/mxwaf-eventstore /usr/local/bin/mxwaf-eventstore
# Checks interface definitions with the module's own code before delivery.
COPY --from=rules /mxwaf-rules /usr/local/bin/mxwaf-rules
# The web UI, read by --ui-dir.
COPY --from=ui /ui /usr/share/mxwaf/ui
# Numeric, so that Kubernetes can verify runAsNonRoot; 65532 is the nonroot
# user of the distroless image.
USER 65532:65532
ARG VERSION=dev
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/matrixplusio/mxwaf" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
ENTRYPOINT ["/usr/local/bin/mxwaf-controlplane"]
