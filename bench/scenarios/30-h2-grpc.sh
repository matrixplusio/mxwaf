# Scenario h2-grpc: HTTP/2 over TLS to an h2c upstream, and unary gRPC
# (GRPCRoute) at fixed rates.
# shellcheck shell=bash
# 96 bytes of "a", base64: a small message like the HTTP case.
# In the JSON form of protobuf a BytesValue is the bare base64 string.
GRPC_DATA='"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"'

scenario_h2_grpc() {
  local r
  for r in $FIXED_RATES; do
    fortio_run "$(mid "h2-$r")" h2-grpc http2 "$r" -c "$CONNECTIONS" -t "$STEP_DURATION" -h2 -stdclient \
      "https://h2.example.com/" || return 1
  done
  for r in $GRPC_RATES; do
    ghz_run "$(mid "grpc-$r")" h2-grpc grpc "$r" "$CONNECTIONS" "$STEP_DURATION" grpc.example.com \
      echo.proto mxwaf.bench.v1.Echo/Unary "$GRPC_DATA" || return 1
  done
}
