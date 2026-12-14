# Scenario bodies: 64 KiB and 1 MiB answers, and 64 KiB and 1 MiB request
# bodies, at a fixed moderate rate (the 1 MiB cases at a quarter of it).
# fortio caps payloads at 256 KiB unless told otherwise (-maxpayloadsizekb).
# shellcheck shell=bash
scenario_bodies() {
  local slow=$(( BODY_RATE / 4 ))
  fortio_run "$(mid body-resp-64k)" bodies response-64KiB "$BODY_RATE" -c "$CONNECTIONS" -t "$STEP_DURATION" \
    "http://bench.example.com/?size=65536" || return 1
  fortio_run "$(mid body-resp-1m)" bodies response-1MiB "$slow" -c "$CONNECTIONS" -t "$STEP_DURATION" \
    "http://bench.example.com/?size=1048576" || return 1
  fortio_run "$(mid body-req-64k)" bodies request-64KiB "$BODY_RATE" -c "$CONNECTIONS" -t "$STEP_DURATION" \
    -payload-size 65536 -maxpayloadsizekb 2048 -content-type application/octet-stream "http://bench.example.com/upload" || return 1
  fortio_run "$(mid body-req-1m)" bodies request-1MiB "$slow" -c "$CONNECTIONS" -t "$STEP_DURATION" \
    -payload-size 1048576 -maxpayloadsizekb 2048 -content-type application/octet-stream "http://bench.example.com/upload" || return 1
}
