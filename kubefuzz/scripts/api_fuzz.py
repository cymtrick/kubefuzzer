#!/usr/bin/env python3
"""Fuzz Kubernetes components in-process.

    scripts/api_fuzz.py [--time 60] [--jobs 3]                 API server: create and update, every built-in type
    scripts/api_fuzz.py --target world [--only job,scheduler]  scheduler, controllers, kube-proxy
    scripts/api_fuzz.py --target security                      pods that Pod Security should refuse but allows
    scripts/api_fuzz.py [--target world] --self-test           planted panics must be found, and stay private

Everything about a finding is written to private-findings/ (not in git). Only a
summary with numbers goes to runs/. A panic here is NOT yet proof that a real
component crashes: the API server recovers most panics of a request, and the
other components run on fakes. See docs/SPEC.md.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import engine
import sim

ROOT = sim.ROOT
TARGETS = {
    "api": {"binary": "build/kubefuzz-api.test", "fuzz": "FuzzAPI", "make": "api",
            "what": "API server create/update code", "unit": "objects", "ok": "accepted",
            "planted": [("kfcanary", "panic")], "test": (40, 5000)},
    # Turns off one check of the policy, which plants a bypass.
    "security": {"binary": "build/kubefuzz-api.test", "fuzz": "FuzzPodSecurity", "make": "api",
                 "what": "Pod Security admission", "unit": "pods", "ok": "valid",
                 "planted": [("runAsNonRoot", "bypass"), ("ephemeralcontainers", "bypass")], "test": (15, 1000)},
    "world": {"binary": "build/kubefuzz-world.test", "fuzz": "FuzzWorld", "make": "world",
              "what": "Scheduler, controllers and kube-proxy", "unit": "sets of objects", "ok": "with accepted edits",
              "planted": [("kfcanary", "panic"), ("kfgoroutine", "process-crash")], "test": (25, 300)},
}


def crashers(out, target, env, dead):
    """A panic in a goroutine kills the worker. The input is in the file it left
    behind, or in testdata/ if Go saved it. Replays each input for its stack
    trace and stores it as a finding. Returns how many inputs there were."""
    saved = out / "testdata" / "fuzz" / target["fuzz"]
    files = list(saved.glob("*")) + (list(out.glob("running-*")) if dead else [])
    for f in files:
        data = f.read_bytes()
        f.unlink()  # Go would run a file in testdata/ first next time, and stop again
        name = hashlib.sha1(data).hexdigest()
        # A worker notes the variant it runs. Go only knows the input the variants
        # come from, so those files need all variants again.
        one_env = dict(env, KUBEFUZZ_VARIANTS="1") if f.name.startswith("running-") else env
        with open(out / "skip", "a") as skip:
            skip.write(name + "\n")
        with tempfile.TemporaryDirectory(dir=out) as d:
            one = Path(d) / "testdata" / "fuzz" / target["fuzz"] / name
            one.parent.mkdir(parents=True)
            one.write_bytes(data)
            r = sim.run([str(ROOT / target["binary"]), f"-test.run=^{target['fuzz']}$/^{name}$", "-test.timeout=20s"],
                        env=dict(one_env, KUBEFUZZ_API_OUT=d), cwd=d, timeout=40)
        log = r.stdout + r.stderr
        if r.returncode == 0:
            if len(files) == 1:  # the only suspect, so worth keeping
                log = "The worker died on this input, but it did not happen again."
            else:
                continue  # another worker's input, interrupted when Go stopped
        text = log[log.rfind("panic: "):] if "panic: " in log else log
        frames = [x for x in re.findall(r"^((?:k8s|sigs\.k8s)\.io/\S+?)\([^()]*\)$", text, re.M) if "/testing." not in x][:3]
        sig = hashlib.sha1("|".join(frames or [text[:200]]).encode()).hexdigest()[:12]
        dst = out / "findings" / f"process-crash-{sig}"
        if not dst.exists():
            dst.mkdir(mode=0o700, parents=True)
            (dst / "go-fuzz-input").write_bytes(data)
            (dst / "report.json").write_text(json.dumps({"finding": {
                "kind": "process-crash", "type": frames[0] if frames else "unknown", "step": "any",
                "message": text[:3000], "signature": sig}}, indent=2))
    return len(files)


def fuzz(out, seconds, jobs, canary="", target="api", only=""):
    """Runs the fuzzer for a fixed time. Returns (per-type counts, findings, output)."""
    t = TARGETS[target]
    out.mkdir(mode=0o700, parents=True)
    env = dict(os.environ, KUBEFUZZ_API_SEEDS=str(ROOT / "overlay/pkg/kubefuzzapi/testdata/seeds.yaml"),
               KUBEFUZZ_WORLD_SEEDS=str(ROOT / "overlay/pkg/kubefuzzworld/testdata"), KUBEFUZZ_COMPONENTS=only,
               KUBEFUZZ_API_OUT=str(out), KUBEFUZZ_CANARY_WORD=canary)
    output, end, bad = "", time.time() + seconds, 0
    while (left := round(end - time.time())) >= 3 or not output:
        cmd = [str(ROOT / t["binary"]), "-test.run=^$", f"-test.fuzz=^{t['fuzz']}$", f"-test.fuzztime={max(left, 3)}s",
               "-test.fuzzminimizetime=1x", f"-test.fuzzcachedir={out / 'corpus'}", f"-test.parallel={jobs}"]
        # Go writes crashers to testdata/ below the working directory.
        with open(out / "fuzz.log", "a+") as log:
            begin = log.tell()
            p = subprocess.Popen(cmd, cwd=out, env=env, stdout=log, stderr=subprocess.STDOUT)
            while p.poll() is None and time.time() < end + 60 and engine.free_gb() > 1:
                time.sleep(0.5)
            stopped = p.poll() is None
            if stopped:
                p.terminate()
            p.wait()
        if not p.returncode or stopped:  # Go killed the workers at the end of the time
            for f in out.glob("running-*"):
                f.unlink()
        with open(out / "fuzz.log") as log:
            log.seek(begin)
            text = log.read()
        output += text
        found = crashers(out, t, env, dead=p.returncode != 0 and not stopped)
        if stopped:
            print(f"stopped early: {engine.free_gb():.1f} GB of disk free, see {out / 'fuzz.log'}")
            break
        if p.returncode and not found:  # not explained by a finding
            bad += 1
            if bad >= 3 or not list(out.glob("stats-*.json")):
                raise sim.InfraError(f"the fuzzer keeps failing (exit {p.returncode}), see {out / 'fuzz.log'}")
    counts = {}
    for f in out.glob("stats-*.json"):
        for typ, c in json.loads(f.read_text()).items():
            n = counts.setdefault(typ, {"Tried": 0, "Accepted": 0, "Findings": 0})
            for k in n:
                n[k] += c[k]
    findings = [json.loads(f.read_text())["finding"] for f in sorted(out.glob("findings/*/report.json"))]
    return counts, findings, output


def report(out, counts, findings):
    rules = {k: counts.pop(k) for k in list(counts) if k.startswith("rule ")}
    total = {k: sum(c[k] for c in counts.values()) for k in ("Tried", "Accepted", "Findings")}
    print(f"\n{'type':<62}{'tried':>9}{'accepted':>10}{'findings':>10}")
    for typ, c in sorted(counts.items()):
        print(f"{typ:<62}{c['Tried']:>9,}{c['Accepted']:>10,}{c['Findings']:>10,}")
    print(f"{'total: ' + str(len(counts)) + ' types':<62}{total['Tried']:>9,}{total['Accepted']:>10,}{total['Findings']:>10,}")
    if rules:
        print(f"\n{'valid pods that break a rule':<62}{'pods':>9}{'refused':>10}")
        for name, c in sorted(rules.items()):
            print(f"{name[5:]:<62}{c['Tried']:>9,}{c['Accepted']:>10,}")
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


def self_test(target):
    out = engine.private_dir() / time.strftime("selftest-%H%M%S")
    checks = []
    seconds, enough = TARGETS[target]["test"]
    for word, kind in TARGETS[target]["planted"]:
        d = out / word
        counts, findings, _ = fuzz(d, seconds, 3, word, target)
        hits = [f for f in findings if f["kind"] == kind and (kind == "bypass" or "nil pointer" in f["message"] or f["message"] == "planted")]
        checks += [(f"the planted {kind} is found", bool(hits)),
                   ("fuzzing continues after it", sum(c["Tried"] for c in counts.values()) > enough)]
    staged = sim.run(["git", "-C", str(ROOT), "add", "-An", "."]).stdout
    checks += [("git add -A would not stage it", "private-findings" not in staged and out.name not in staged),
               ("only the owner can read it", (out.parent.stat().st_mode & 0o77) == 0)]
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    if all(ok for _, ok in checks):
        shutil.rmtree(out)  # planted, not real
        return 0
    return 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", choices=TARGETS, default="api")
    ap.add_argument("--only", default="", help="world: comma-separated components")
    ap.add_argument("--time", type=int, default=60)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    t = TARGETS[a.target]
    if not (ROOT / t["binary"]).exists():
        raise sim.InfraError(f"{t['binary']} is missing; run: make {t['make']}")
    if a.self_test:
        return self_test(a.target)
    out = engine.private_dir() / time.strftime(f"{a.target}-%Y%m%d-%H%M%S")
    counts, findings, _ = fuzz(out, a.time, a.jobs, target=a.target, only=a.only)
    total, kinds = report(out, counts, findings)
    if not total["Tried"]:
        raise sim.InfraError(f"nothing was fuzzed, see {out / 'fuzz.log'}")
    engine.write_summary(out.name, [f"{t['what']}, {a.time} s, {a.jobs} workers.", "",
                                    f"{total['Tried']:,} {t['unit']} of {len(counts)} kinds, {total['Accepted']:,} {t['ok']}.",
                                    f"{len(findings)} unique untriaged finding(s)."])
    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except sim.InfraError as e:
        print("api_fuzz:", e, file=sys.stderr)
        sys.exit(2)
