# The benchmark's own programs in one image: backend, demo and benchtool.
# 压测自己的程序合在一个镜像里：backend、demo、benchtool。
#
#   docker build -t mxwaf-bench:dev bench/
#
# Base images are the control plane's, pinned by digest the same way.
# 基础镜像与控制面相同，同样按摘要钉死。
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o /out/backend ./backend \
 && CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o /out/demo ./demo \
 && CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o /out/benchtool ./tools/benchtool

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/ /usr/local/bin/
# Numeric, so that the kubelet can check runAsNonRoot (distroless nonroot is 65532).
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/backend"]
