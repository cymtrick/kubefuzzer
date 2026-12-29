#!/usr/bin/env bash
# Builds build/kubefuzz-world.test: scheduler, controllers and kube-proxy.
# KUBEFUZZ_NO_PROXY=1 leaves kube-proxy out.
#
# kube-proxy is marked "linux only", but the code under test only talks to fakes
# here. For this build, copies of its files without that mark replace the
# originals (go build -overlay). The Kubernetes source is not changed.
set -euo pipefail
cd "$(dirname "$0")/.."
rsync -a overlay/ third_party/kubernetes/
flags=()
if [ -z "${KUBEFUZZ_NO_PROXY:-}" ]; then
  python3 scripts/unlinux.py
  flags=(-tags=kubefuzzproxy -overlay "$PWD/build/unlinux/overlay.json")
  export GOWORK="$PWD/build/unlinux/go.work"
fi
source scripts/guard.sh
guarded bash -c 'cd third_party/kubernetes && exec "${GO:-go}" test -p 3 -c "-ldflags=-s -w -linkmode=internal" -fuzz=FuzzWorld "$@" -o ../../build/kubefuzz-world.test ./pkg/kubefuzzworld/' _ ${flags[@]+"${flags[@]}"}
