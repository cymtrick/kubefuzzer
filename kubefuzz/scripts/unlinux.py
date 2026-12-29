#!/usr/bin/env python3
"""Writes copies of kube-proxy's Linux-only files without the build constraint,
an overlay.json for `go build -overlay` that uses them, and a go.work. See build-world.sh."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

K8S = Path(__file__).resolve().parent.parent / "third_party/kubernetes"
OUT = K8S.parent.parent / "build/unlinux"
DIRS = ["pkg/proxy/iptables", "pkg/proxy/nftables", "pkg/proxy/metrics", "pkg/proxy/util",
        "pkg/util/iptables", "pkg/util/iptables/testing"]

replace = {}
OUT.mkdir(parents=True, exist_ok=True)
for d in DIRS:
    for f in sorted((K8S / d).glob("*.go")):
        if f.name.endswith("_test.go"):
            continue
        text = f.read_text()
        if re.search(r"^//go:build !linux$", text, re.M):
            replace[str(f)] = ""  # hide the stub for other systems
        elif re.search(r"^//go:build linux$", text, re.M) or f.stem.endswith("_linux"):
            copy = OUT / (d.replace("/", "_") + "_" + f.stem + ".txt")
            copy.write_text(re.sub(r"^//go:build linux$", "", text, count=1, flags=re.M))
            if f.stem.endswith("_linux"):  # the name is a constraint too
                replace[str(f)] = ""
                f = f.with_name(f.stem[:-6] + "_kubefuzz.go")
            replace[str(f)] = str(copy)
# Cleaning up connection tracking needs kernel data, so it is left out: NOT FUZZED.
ct = K8S / "pkg/proxy/conntrack"
for f in ct.glob("*.go"):
    if "//go:build linux" in f.read_text() and not f.name.endswith("_test.go"):
        replace[str(f)] = ""
(OUT / "conntrack.txt").write_text("""package conntrack

import (
	v1 "k8s.io/api/core/v1"

	"k8s.io/kubernetes/pkg/proxy"
)

type Interface interface{}

func New() Interface     { return nil }
func NewFake() Interface { return nil }

func CleanStaleEntries(Interface, v1.IPFamily, proxy.ServicePortMap, proxy.EndpointsMap) {}
""")
replace[str(ct / "kubefuzz_stub.go")] = str(OUT / "conntrack.txt")

# knftables lists existing tables through netlink. Its fake, used here, does not.
mod = Path(subprocess.run([os.environ.get("GO", "go"), "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/knftables"],
                          cwd=K8S, check=True, capture_output=True, text=True).stdout.strip())
copy = OUT / "knftables"
shutil.rmtree(copy, ignore_errors=True)
copy.mkdir()
for f in [*mod.glob("*.go"), mod / "go.mod"]:
    if not f.name.endswith("_test.go"):
        (copy / f.name).write_bytes(f.read_bytes())
(copy / "netlink.go").write_text("""package knftables

import (
	"context"
	"errors"
)

type netlink interface {
	List(ctx context.Context, objectType string) ([]string, error)
	ListAll(ctx context.Context) (map[string][]string, error)
}

func newNetlinkAdapter(Family, string) (netlink, error) { return nil, errors.New("not in this build") }
""")
# The module cache cannot be overlaid, so a second workspace file points to the copy.
work = (K8S / "go.work").read_text()
work = re.sub(r"^(\s*(?:use )?)(\.\S*)", lambda m: m[1] + os.path.normpath(K8S / m[2]), work, flags=re.M)
(OUT / "go.work").write_text(work + f"\nreplace sigs.k8s.io/knftables => {copy}\n")
if (K8S / "go.work.sum").exists():
    shutil.copy(K8S / "go.work.sum", OUT / "go.work.sum")
(OUT / "overlay.json").write_text(json.dumps({"Replace": replace}, indent=1))
