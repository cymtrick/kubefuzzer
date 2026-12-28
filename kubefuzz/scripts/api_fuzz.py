#!/usr/bin/env python3
"""Fuzz the API server's create and update code for every built-in type.

    scripts/api_fuzz.py [--time 60] [--jobs 3]   one run, then exit
    scripts/api_fuzz.py --self-test              a planted panic must be found, and stay private

Everything about a finding is written to private-findings/ (not in git). Only a
summary with numbers goes to runs/. This runs the server's code in-process: a
panic here is NOT yet proof that a real API server crashes, because the server
recovers most panics of a request. See docs/SPEC.md.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import engine
import sim

ROOT = sim.ROOT
BINARY = ROOT / "build/kubefuzz-api.test"
SEEDS = ROOT / "overlay/pkg/kubefuzzapi/testdata/seeds.yaml"


def fuzz(out, seconds, jobs, canary=""):
    """Runs the fuzzer for a fixed time. Returns (per-type counts, findings, output)."""
    out.mkdir(mode=0o700, parents=True)
    env = dict(os.environ, KUBEFUZZ_API_SEEDS=str(SEEDS), KUBEFUZZ_API_OUT=str(out), KUBEFUZZ_CANARY_WORD=canary)
    cmd = [str(BINARY), "-test.run=^$", "-test.fuzz=^FuzzAPI$", f"-test.fuzztime={seconds}s",
           f"-test.fuzzcachedir={out / 'corpus'}", f"-test.parallel={jobs}"]
    # Go writes crashers to testdata/ below the working directory.
    p = subprocess.Popen(cmd, cwd=out, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    end = time.time() + seconds + 60
    while p.poll() is None and time.time() < end and engine.free_gb() > 1:
        time.sleep(0.5)
    stopped = p.poll() is None
    if stopped:
        p.terminate()
    output = p.communicate()[0]
    (out / "fuzz.log").write_text(output)
    counts = {}
    for f in out.glob("stats-*.json"):
        for typ, c in json.loads(f.read_text()).items():
            t = counts.setdefault(typ, {"Tried": 0, "Accepted": 0, "Findings": 0})
            for k in t:
                t[k] += c[k]
    findings = [json.loads(f.read_text())["finding"] for f in sorted(out.glob("findings/*/report.json"))]
    if stopped or p.returncode:
        print(f"the fuzzer did not end normally (exit {p.returncode}), see {out / 'fuzz.log'}")
    return counts, findings, output


def report(out, counts, findings):
    total = {k: sum(c[k] for c in counts.values()) for k in ("Tried", "Accepted", "Findings")}
    print(f"\n{'type':<62}{'tried':>9}{'accepted':>10}{'findings':>10}")
    for typ, c in sorted(counts.items()):
        print(f"{typ:<62}{c['Tried']:>9,}{c['Accepted']:>10,}{c['Findings']:>10,}")
    print(f"{'total: ' + str(len(counts)) + ' types':<62}{total['Tried']:>9,}{total['Accepted']:>10,}{total['Findings']:>10,}")
    lines = ["# Findings, not triaged", "", "PRIVATE: may be vulnerabilities. Do not commit or post.", ""]
    for f in findings:
        lines += [f"## {f['kind']} {f['signature']}", "", f"{f['type']}, during {f['step']}", "", "```", f["message"][:1500], "```", ""]
    (out / "FINDINGS.md").write_text("\n".join(lines))
    kinds = {}
    for f in findings:
        kinds[f["kind"]] = kinds.get(f["kind"], 0) + 1
    print(f"\n{len(findings)} unique finding(s): " + (", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) or "none"))
    print(f"private: {os.path.relpath(out)}")
    return total, kinds


def self_test():
    out = engine.private_dir() / time.strftime("selftest-%H%M%S")
    counts, findings, _ = fuzz(out, 40, 3, "kfcanary")
    panics = [f for f in findings if f["kind"] == "panic" and "nil pointer" in f["message"]]
    staged = sim.run(["git", "-C", str(ROOT), "add", "-An", "."]).stdout
    checks = [("the planted panic is found by search", bool(panics)),
              ("fuzzing continues after it", sum(c["Tried"] for c in counts.values()) > 5000),
              ("git add -A would not stage it", "private-findings" not in staged and out.name not in staged),
              ("only the owner can read it", (out.parent.stat().st_mode & 0o77) == 0)]
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(ok for _, ok in checks) else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--time", type=int, default=60)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if not BINARY.exists():
        raise sim.InfraError("build/kubefuzz-api.test is missing; run: make api")
    if a.self_test:
        return self_test()
    out = engine.private_dir() / time.strftime("api-%Y%m%d-%H%M%S")
    counts, findings, _ = fuzz(out, a.time, a.jobs)
    total, kinds = report(out, counts, findings)
    if not total["Tried"]:
        raise sim.InfraError(f"nothing was fuzzed, see {out / 'fuzz.log'}")
    engine.write_summary(out.name, [f"API server create/update code, {a.time} s, {a.jobs} workers.", "",
                                    f"{total['Tried']:,} objects of {len(counts)} types, {total['Accepted']:,} accepted.",
                                    f"{len(findings)} unique untriaged finding(s)."])
    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except sim.InfraError as e:
        print("api_fuzz:", e, file=sys.stderr)
        sys.exit(2)
