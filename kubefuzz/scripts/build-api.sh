#!/usr/bin/env bash
# Builds build/kubefuzz-api.test. Stops if the disk is nearly full.
set -euo pipefail
cd "$(dirname "$0")/.."
rsync -a overlay/ third_party/kubernetes/
( cd third_party/kubernetes && exec go test -p 3 -c -fuzz=FuzzAPI -o ../../build/kubefuzz-api.test ./pkg/kubefuzzapi/ ) & pid=$!
while kill -0 $pid 2>/dev/null; do
  if [ "$(df -m . | awk 'NR==2{print $4}')" -lt 500 ]; then
    echo "less than 500 MB of disk free, stopping the build" >&2
    kill $pid
  fi
  sleep 1
done
wait $pid
