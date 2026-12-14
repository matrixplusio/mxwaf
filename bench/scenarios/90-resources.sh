# Scenario resources: the data plane's CPU and memory idle and at fixed rates,
# for CPU cores per 1000 requests per second. Every other measurement records
# them too; this one keeps the rate steady and nothing else running.
# shellcheck shell=bash
scenario_resources() {
  local s0 s1 t0 t1 r id
  id="$(mid resources-idle)"
  s0="$(dataplane_stats || true)"; t0="$(now_ns)"
  sleep 30
  t1="$(now_ns)"; s1="$(dataplane_stats || true)"
  printf '{}\n' > "$RUN_DIR/raw/$id.json"
  write_meta "$id" none resources idle 0 "$s0" "$s1" "$t0" "$t1"
  for r in $FIXED_RATES; do
    fortio_run "$(mid "resources-$r")" resources steady "$r" -c "$CONNECTIONS" -t "$STEP_DURATION" \
      "http://bench.example.com/" || return 1
  done
}
