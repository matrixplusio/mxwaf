# ghz 0.121.0 for the load Pods, from the project's release tarballs. The
# published image (ghcr.io/bojand/ghz:0.121.0) is linux/amd64 only, so on an
# arm64 node it would run emulated and the load tool, not the gateway, would
# set the numbers. The tarballs' SHA-256 are the ones the release publishes
# (ghz-linux-<arch>.tar.gz.sha256), checked by the build.
#   docker build -t mxwaf-bench-ghz:0.121.0 bench/tools/ghz
FROM golang:1.27.3@sha256:2920bb124f1a2e12a1d39f0cab756ae0068441ee1da7655dec7f5e374944095b AS fetch
ARG TARGETARCH
ADD --checksum=sha256:02a40abcfc10b98eab5b693511abe044f5a3410d77bcc86c9a3a0eeb615eb77a \
    https://github.com/bojand/ghz/releases/download/v0.121.0/ghz-linux-arm64.tar.gz /tmp/ghz-arm64.tar.gz
ADD --checksum=sha256:9ae3b93f2c46dac9136e29e81b4a1de8d4e56f092a6fe46884a25c9c83cb2324 \
    https://github.com/bojand/ghz/releases/download/v0.121.0/ghz-linux-x86_64.tar.gz /tmp/ghz-amd64.tar.gz
RUN mkdir /out && tar -xzf "/tmp/ghz-${TARGETARCH}.tar.gz" -C /out ghz && /out/ghz --version

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=fetch /out/ghz /ghz
# Numeric, so that the kubelet can check runAsNonRoot (distroless nonroot is 65532).
USER 65532:65532
ENTRYPOINT ["/ghz"]
