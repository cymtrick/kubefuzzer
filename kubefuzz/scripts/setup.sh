#!/usr/bin/env bash
# Fetch pinned sources. Sparse/shallow clones keep this to ~300 MB on disk.
set -euo pipefail
cd "$(dirname "$0")/.."
KUBE_VERSION=${KUBE_VERSION:-v1.37.2}
LPM_VERSION=${LPM_VERSION:-v1.1}
mkdir -p third_party
if [ ! -d third_party/kubernetes ]; then
  git clone --depth 1 --branch "$KUBE_VERSION" --filter=blob:none --sparse \
    https://github.com/kubernetes/kubernetes.git third_party/kubernetes
  # vendor/, test/, docs are not needed; modules come from the module cache.
  git -C third_party/kubernetes sparse-checkout set pkg cmd staging third_party test/utils plugin
fi
if [ ! -d third_party/llvm-project ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/llvm/llvm-project.git third_party/llvm-project
  git -C third_party/llvm-project sparse-checkout set --no-cone /compiler-rt/lib/fuzzer/
fi
if [ ! -d third_party/libprotobuf-mutator ]; then
  git clone --depth 1 --branch "$LPM_VERSION" https://github.com/google/libprotobuf-mutator.git third_party/libprotobuf-mutator
fi
command -v go >/dev/null || { echo "need Go >= 1.26 (Kubernetes $KUBE_VERSION requires it)"; exit 1; }
[ -x "${PROTOBUF:-/opt/homebrew/opt/protobuf@21}/bin/protoc" ] || \
  echo "warning: protobuf 3.21 not found; on macOS: brew install protobuf@21 (or set PROTOBUF=...)"
echo "sources ready (Kubernetes $KUBE_VERSION)"
