#!/usr/bin/env bash
# Run the LPM kubelet fuzzer with the settings the Go runtime needs.
#
#  -handle_segv/bus/fpe=0  Go turns these signals into panics; libFuzzer must
#                          not grab them first or nil dereferences are lost.
#  GOTRACEBACK=crash       panics in kubelet goroutines abort() instead of
#                          exit(2), so libFuzzer still saves the crash input.
#  -max_len                serialized pods are bigger than the 4 KB default.
set -euo pipefail
cd "$(dirname "$0")/.."
FUZZ_TIME=${FUZZ_TIME:-600}
JOBS=${JOBS:-1}
OUT=${OUT:-runs/lpm-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$OUT/corpus" "$OUT/artifacts" "$OUT/findings"
cp -n corpus/seeds/* "$OUT/corpus/" 2>/dev/null || true
echo "run dir: $OUT"
export GOTRACEBACK=crash KUBEFUZZ_FINDINGS="$OUT/findings"
./build/kubefuzz-lpm "$OUT/corpus" \
  -artifact_prefix="$OUT/artifacts/" \
  -max_total_time="$FUZZ_TIME" -max_len=65536 -timeout=30 -rss_limit_mb=4096 \
  -handle_segv=0 -handle_bus=0 -handle_fpe=0 -handle_abrt=1 \
  -print_final_stats=1 -reload=60 \
  -dict=cpp/kubelet.dict \
  $( [ "$JOBS" -gt 1 ] && echo "-fork=$JOBS -ignore_crashes=1" ) \
  "$@" 2>&1 | tee "$OUT/fuzz.log"
