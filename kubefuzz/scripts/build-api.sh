#!/usr/bin/env bash
# Builds build/kubefuzz-api.test. Stops if the disk is nearly full.
set -euo pipefail
cd "$(dirname "$0")/.."
rsync -a overlay/ third_party/kubernetes/
source scripts/guard.sh
guarded bash -c 'cd third_party/kubernetes && exec "${GO:-go}" test -p 3 -c "-ldflags=-s -w -linkmode=internal" -fuzz=FuzzAPI -o ../../build/kubefuzz-api.test ./pkg/kubefuzzapi/'
