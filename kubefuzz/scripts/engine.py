#!/usr/bin/env python3
"""Fuzz the kubelet without supervision and verify every finding.

    scripts/engine.py run [--time 600]    fuzz, triage, verify on a real cluster, report
    scripts/engine.py verify DIR          only triage and verify an existing campaign
    scripts/engine.py ledger              list every finding ever verified
    scripts/engine.py self-test           prove that true and false findings are told apart

The funnel, from fast and approximate to slow and real:
  1. fuzz     kubefuzz-lpm, 100+ pods/s, real kubelet code with fakes around it.
              Restarted after every crash, so one bug does not end the campaign.
  2. triage   one entry per unique signature; must reproduce twice in-process.
  3. verify   replay on a kind cluster (about a minute each) and look for the
              SAME symptom, next to a control pod.
Verdicts are kept in private-findings/ledger.json, so a finding is verified only once per
Kubernetes version.

Exit code: 0 = nothing new, 1 = CONFIRMED or OTHER SYMPTOM, 2 = something could
not be tested (INCONCLUSIVE, or the fuzzer itself failed).

Verdicts:
  CONFIRMED       the same symptom on a real cluster, twice
  KNOWN           the same, but already covered by an upstream issue
  OTHER SYMPTOM   the cluster misbehaved in a different way: look at it by hand
  NOT REPRODUCED  the real cluster handled the pod: probably a harness artefact
  UNREACHABLE     a real apiserver refuses the pod, so the kubelet never sees it
  FLAKY           does not reproduce in-process
  INCONCLUSIVE    the replay could not test it (reason in the report)

--status spec (default) fuzzes only what a user can put in a manifest. --status
status also fuzzes the pod status, which needs pods/status write access.
"""
import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import sim

ROOT = sim.ROOT
TOOL = ROOT / "build/kubefuzz"
FUZZER = ROOT / "build/kubefuzz-lpm"
PRIVATE = ROOT / "private-findings"  # ignored by git: a finding may be a vulnerability
LEDGER = PRIVATE / "ledger.json"
MIN_FREE_GB = 2.0   # stop fuzzing below this
KUBE_HARNESS = "v1.37.2"
ORDER = ("CONFIRMED", "OTHER SYMPTOM", "KNOWN", "INCONCLUSIVE", "FLAKY", "NOT REPRODUCED", "UNREACHABLE")
FINAL = {"CONFIRMED", "KNOWN", "NOT REPRODUCED", "UNREACHABLE"}  # not tried again

# Harness invariant message -> the symptom sim.symptoms() looks for.
SYMPTOM = (("kubelet has no status for pod", "no-status"), ("unknown pod phase", "unknown-phase"),
           ("which is not in the pod spec", "status-not-in-spec"), ("duplicate", "duplicate-status"),
           ("states set at once", "several-states"))


# ---------------------------------------------------------------- fuzz ---

def free_gb():
    return shutil.disk_usage(ROOT).free / 1e9


@contextlib.contextmanager
def ram_dir(jobs):
    """A temporary directory in memory, or an ordinary one if that fails.

    The kubelet syncs its state files to disk for every pod. On an SSD that is
    about half of the run time, and it wears the drive.
    """
    shm = Path("/dev/shm")
    with tempfile.TemporaryDirectory(prefix="kubefuzz-", dir=shm if shm.is_dir() else None) as tmp:
        device = ""
        if sys.platform == "darwin":
            sectors = (64 + 32 * jobs) * 2048  # 512-byte sectors; only used memory is taken
            words = sim.run(["hdiutil", "attach", "-nomount", f"ram://{sectors}"]).stdout.split()
            device = words[0] if words and re.fullmatch(r"/dev/disk\d+", words[0]) else ""
            if not device or sim.run(["newfs_hfs", "-v", "kubefuzz", device]).returncode or \
                    sim.run(["mount", "-t", "hfs", "-o", "nobrowse", device, tmp]).returncode:
                print("no RAM disk, using the normal temporary directory (slower)", flush=True)
        try:
            yield tmp
        finally:
            if device:
                sim.run(["umount", "-f", tmp])
                sim.run(["hdiutil", "detach", "-force", device])


def fuzz(out, seconds, jobs, status, extra_env=None):
    """Runs the fuzzer for the whole time, restarting it after each crash."""
    with ram_dir(jobs) as tmp:
        return fuzz_in(out, seconds, jobs, status, {"TMPDIR": tmp, **(extra_env or {})})


def fuzz_in(out, seconds, jobs, status, extra_env):
    if not FUZZER.exists():
        raise sim.InfraError("build/kubefuzz-lpm is missing; run: make lpm seeds")
    for d in ("corpus", "artifacts", "findings"):
        (out / d).mkdir(parents=True, exist_ok=True)
    for seed in (ROOT / "corpus/seeds").glob("*"):
        if not (out / "corpus" / seed.name).exists():
            shutil.copy(seed, out / "corpus")
    env = dict(os.environ, GOTRACEBACK="crash", KUBEFUZZ_FINDINGS=str(out / "findings"), KUBEFUZZ_STATUS=status,
               KUBEFUZZ_STATS_EVERY="1000", **extra_env)
    end, stop, lock = time.time() + seconds, threading.Event(), threading.Lock()
    total = {"execs": 0, "ran": 0, "restarts": 0, "cov": 0, "workers": jobs, "error": ""}
    procs = set()

    def worker(n):
        quick_deaths = 0
        with open(out / f"fuzz-{n}.log", "a") as log:
            while not stop.is_set() and end - time.time() > 1:
                began, execs, ran = time.time(), 0, 0.0
                p = subprocess.Popen(
                    [str(FUZZER), str(out / "corpus"), f"-artifact_prefix={out / 'artifacts'}/",
                     f"-max_total_time={int(end - time.time())}", "-max_len=65536", "-timeout=30",
                     "-rss_limit_mb=2048", "-handle_segv=0", "-handle_bus=0", "-handle_fpe=0", "-handle_abrt=1",
                     "-print_final_stats=1", "-reload=30", f"-dict={ROOT / 'cpp/kubelet.dict'}"],
                    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace")
                with lock:
                    procs.add(p)
                for line in p.stderr:
                    # These two are almost all of the output (hundreds of MB an hour).
                    if line.startswith("[libprotobuf ERROR") or "\tREDUCE" in line:
                        continue
                    log.write(line)
                    if m := re.match(r"#(\d+)\t.*?cov: (\d+)", line):
                        execs = max(execs, int(m[1]))
                        with lock:
                            total["cov"] = max(total["cov"], int(m[2]))
                    elif m := re.match(r"stat::number_of_executed_units:\s+(\d+)", line):
                        execs = max(execs, int(m[1]))
                    elif m := re.match(r"kubefuzz: \d+ inputs .* ran kubelet ([\d.]+)%", line):
                        ran = float(m[1]) / 100
                p.wait()
                log.flush()
                with lock:
                    procs.discard(p)
                    total["execs"] += execs
                    total["ran"] += int(execs * ran)
                    if not stop.is_set() and end - time.time() > 1:
                        total["restarts"] += 1
                quick_deaths = quick_deaths + 1 if time.time() - began < 5 else 0
                if quick_deaths >= 5:
                    with lock:
                        total["error"] = f"worker {n} keeps dying at startup, see {out / f'fuzz-{n}.log'}"
                    return

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(jobs)]
    for t in threads:
        t.start()
    try:
        while any(t.is_alive() for t in threads):
            time.sleep(1)
            if free_gb() < MIN_FREE_GB and not stop.is_set():
                total["error"] = f"stopped early: less than {MIN_FREE_GB} GB of disk free"
                stop.set()
                with lock:
                    for p in procs:
                        p.terminate()
    except KeyboardInterrupt:
        stop.set()
        with lock:
            for p in procs:
                p.terminate()
        total["error"] = "interrupted"
    for t in threads:
        t.join()
    return total


# -------------------------------------------------------------- triage ---

def varint(data, i):
    value = shift = 0
    while True:
        value |= (data[i] & 0x7F) << shift
        shift += 7
        i += 1
        if data[i - 1] < 0x80:
            return value, i


def encode_varint(n):
    out = bytearray()
    while n > 0x7F:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    return bytes(out + bytes([n]))


def fields(data):
    """Splits a protobuf message into (field number, raw field, payload)."""
    i = 0
    while i < len(data):
        start = i
        tag, i = varint(data, i)
        payload = b""
        if tag & 7 == 0:
            _, i = varint(data, i)
        elif tag & 7 == 2:
            size, i = varint(data, i)
            payload = data[i:i + size]
            i += size
        else:
            i += {1: 8, 5: 4}[tag & 7]
        yield tag >> 3, data[start:i], payload


def drop_status(data):
    """A FuzzInput whose pod has the status of a new pod (phase Pending).

    In spec mode the fuzzer does this in memory, but the crash-* files that
    libFuzzer writes hold the original bytes.
    """
    out = b""
    for number, raw, payload in fields(data):
        if number == 1:
            pod = b"".join(f for n, f, _ in fields(payload) if n != 3) + b"\x1a\x09\x0a\x07Pending"
            raw = b"\x0a" + encode_varint(len(pod)) + pod
        out += raw
    return out


def in_process(path, canary=False, node=True):
    """Runs an input through the harness. Returns its report."""
    env = dict(os.environ, **({} if node else {"KUBEFUZZ_NO_NODE": "1"}))
    cmd = [str(TOOL), "repro", "-json", "-print-pod=false", "-findings", "", "-timeout", "40s"]
    r = subprocess.run(cmd + (["-canary"] if canary else []) + [str(path)], capture_output=True, text=True,
                       errors="replace", env=env, timeout=300)
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            return json.loads(line)
    raise sim.InfraError(f"{path}: the harness gave no report: {(r.stdout + r.stderr).strip()[-300:]}")


def key_of(finding):
    return f"{finding['kind']}-{finding['signature']}" + ("-known" if finding.get("known") else "")


def triage(out, canary=False, status="status"):
    """Unique findings of a campaign: key -> {finding, api_valid, samples, flaky}."""
    # Panics in kubelet goroutines kill the fuzzer before it can save a finding.
    # They, and hangs, only exist as libFuzzer artifacts.
    paths = sorted(out.glob("findings/*/input-*.bin"))
    for p in sorted(out.glob("artifacts/*")):
        if not p.name.startswith(("crash-", "timeout-", "oom-")):
            continue
        if status == "spec":
            clean = out / "artifacts" / f"spec-{p.name}"
            try:
                clean.write_bytes(drop_status(p.read_bytes()))
            except (IndexError, KeyError):  # not a protobuf message
                continue
            p = clean
        paths.append(p)
    found, flaky, seen = {}, [], set()
    for path in paths:
        data = path.read_bytes()
        if data in seen:
            continue
        seen.add(data)
        first, second = in_process(path, canary), in_process(path, canary)
        keys = {key_of(f) for f in second.get("findings") or []}
        hits = [f for f in first.get("findings") or [] if key_of(f) in keys]
        if not hits:
            flaky.append(path)
        for f in hits:
            entry = found.setdefault(key_of(f), {"finding": f, "api_valid": first["input"]["apiValid"], "samples": []})
            entry["samples"].append(path)
    return found, flaky


# -------------------------------------------------------------- verify ---

def expected(finding):
    if finding["kind"] == "invariant-violation":
        return next((s for text, s in SYMPTOM if text in finding["message"]), None)
    return "hang" if finding["kind"] == "timeout" else "panic"


def matches(res, finding):
    """Does the cluster show the symptom the harness reported?"""
    want = expected(finding)
    if want == "panic":
        top = finding.get("topFrame", "").split(" (")[0].split("/")[-1]
        return any(p["component"] == "kubelet" and (not top or top in "\n".join(p["trace"])) for p in res["panics"])
    if want == "hang":
        return False  # any stuck pod becomes OTHER SYMPTOM: a human has to compare the two
    return want in res["symptoms"]


def replay(path, outdir):
    data = sim.decode_input(path)
    # The name must be unique: it is also the name of the evidence folder.
    res = sim.run_case(str(path), sim.as_text(data["pod"]), 30, outdir, replay=True,
                       objects=data["objects"], update=data["update"])
    if not sim.wait_until(sim.healthy, 60):
        print("    cluster did not recover, recreating it", flush=True)
        sim.cluster_down()
        sim.cluster_up(recreate=True)
    return res


def verify(entry, outdir, canary=False):
    """Returns (verdict, reason, evidence folder)."""
    f = entry["finding"]
    if f["kind"] == "harness-error":
        return "INCONCLUSIVE", "the harness itself failed: " + f["message"][:200], ""
    if not entry["api_valid"]:
        return "UNREACHABLE", "the pod fails API validation", ""
    if expected(f) is None:
        return "INCONCLUSIVE", "no cluster check for this invariant: " + f["message"][:200], ""
    # The cluster has its own node object. An input that needs the fuzzed one
    # cannot be judged there.
    samples = [p for p in entry["samples"]
               if key_of(f) in {key_of(x) for x in in_process(p, canary, node=False).get("findings") or []}]
    if not samples:
        return "INCONCLUSIVE", "only happens with the fuzzed Node object", ""

    refused, other, negative, blocked = "", None, 0, ""
    for n, path in enumerate(samples[:2]):
        res = replay(path, outdir / f"replay-{n + 1}")
        if matches(res, f):
            why = f"{expected(f)} seen on the cluster"
            if expected(f) in res["control_symptoms"]:
                why += "; the control pod shows it too, so a plain pod create is enough"
            elif res["pods"] > 1 and expected(f) not in ("panic", "hang"):
                why += "; the control pod was fine"
            if f.get("known"):
                return "KNOWN", f"{f['known']}: {why}", res.get("saved", "")
            again = replay(path, outdir / f"replay-{n + 1}-again")
            if matches(again, f):
                return "CONFIRMED", why, res.get("saved", "")
            return "INCONCLUSIVE", "seen on the cluster once, not the second time", res.get("saved", "")
        if res["verdict"] in sim.FINDINGS:
            other = res
        elif res["rejected"]:
            # Validation is the same everywhere. Other refusals (a missing
            # RuntimeClass, a quota) depend on what this cluster has.
            if any("is invalid" in m for m in res["rejected"]):
                refused = res["rejected"][0][:300]
            else:
                blocked = "refused by this cluster: " + res["rejected"][0][:280]
        elif res["verdict"] == "OK":
            negative += 1
        else:
            blocked = "; ".join(res["notes"])[:300] or res["verdict"]
    if other:
        what = [p["line"] for p in other["panics"]] + other["restarts"] + other["stuck"] + other["symptoms"]
        return "OTHER SYMPTOM", f"expected {expected(f)}, saw: {'; '.join(what)[:300]}", other.get("saved", "")
    if negative:
        return "NOT REPRODUCED", f"no {expected(f)}: the pod ran and was deleted normally ({negative} input(s) tried)", ""
    if blocked:
        return "INCONCLUSIVE", "the pod did not run on the cluster: " + blocked, ""
    return "UNREACHABLE", "the apiserver refused it: " + refused, ""


def private_dir():
    """The folder for anything that may be a security issue."""
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    PRIVATE.chmod(0o700)
    if sim.run(["git", "-C", str(ROOT), "check-ignore", "-q", str(PRIVATE / "x")]).returncode == 1:
        raise sim.InfraError("private-findings/ is not ignored by git; add it to .gitignore first")
    return PRIVATE


def write_summary(name, lines):
    """The only output that may be committed: numbers, no details."""
    path = ROOT / "runs" / f"{name}-summary.md"
    path.write_text("\n".join([f"# {name}", "", *lines, "",
                               "Details are in `private-findings/`, which is not in git (docs/SPEC.md)."]) + "\n")
    return path


def load_ledger():
    return json.loads(LEDGER.read_text()) if LEDGER.exists() else {}


def store(ledger):
    private_dir()
    tmp = LEDGER.with_suffix(".tmp")
    tmp.write_text(json.dumps(ledger, indent=2, sort_keys=True))
    tmp.replace(LEDGER)


def verify_campaign(out, use_cluster=True, retry=False, status="status"):
    """Triages a campaign, verifies what is new, returns {key: ledger entry}."""
    print("triage: running every saved input twice in-process", flush=True)
    found, flaky = triage(out, status=status)
    ledger, results, cluster, broken = load_ledger(), {}, None, ""
    print(f"triage: {len(found)} unique finding(s), {len(flaky)} input(s) that do not reproduce", flush=True)
    for key, entry in found.items():
        ledger_key = f"{KUBE_HARNESS} {key}"
        old = ledger.get(ledger_key)
        if old and old["verdict"] in FINAL and not retry:
            print(f"  {old['verdict']:<14} {key}  (verified {old['date']})", flush=True)
            results[key] = old
            continue
        verdict, why, evidence = "INCONCLUSIVE", broken or "not run on a cluster yet", ""
        if use_cluster and not broken:
            try:
                if cluster is None:
                    sim.cluster_up()
                    cluster = sim.kubectl("get", "nodes", "-o", "jsonpath={.items[0].status.nodeInfo.kubeletVersion}").stdout
            except sim.InfraError as e:
                why = broken = f"no cluster: {e}"
            else:
                try:
                    verdict, why, evidence = verify(entry, out / "evidence" / key)
                except (sim.InfraError, subprocess.TimeoutExpired, ValueError, KeyError) as e:
                    why = f"the replay failed: {type(e).__name__}: {e}"[:300]
        f = entry["finding"]
        results[key] = {"verdict": verdict, "reason": why, "evidence": evidence, "cluster": cluster or "",
                        "message": f["message"][:500], "topFrame": f.get("topFrame", ""), "step": f.get("step", ""),
                        "known": f.get("known", ""), "date": time.strftime("%Y-%m-%d"),
                        "inputs": [os.path.relpath(p, ROOT) for p in entry["samples"]]}
        print(f"  {verdict:<14} {key}\n                 {why}", flush=True)
        if use_cluster and not broken:
            ledger[ledger_key] = results[key]
            store(ledger)
    for p in flaky:
        results[p.name] = {"verdict": "FLAKY", "reason": "no finding when run again in-process", "evidence": "",
                           "message": "", "inputs": [os.path.relpath(p, ROOT)]}
    return results


def write_report(out, stats, results):
    lines = [f"# Fuzzing campaign {out.name}", "", f"Harness: Kubernetes {KUBE_HARNESS}.", ""]
    if stats:
        lines += ["| Pods generated | Reached the kubelet | Code edges | Workers | Restarts after a crash |",
                  "|---|---|---|---|---|",
                  f"| {stats['execs']:,} | {stats['ran']:,} | {stats['cov']:,} | {stats['workers']} | {stats['restarts']} |", ""]
        if stats["error"]:
            lines += [f"**Note:** {stats['error']}", ""]
    lines += ["| Verdict | Finding | Why | Input |", "|---|---|---|---|"]
    for key, r in sorted(results.items(), key=lambda kv: ORDER.index(kv[1]["verdict"])):
        cell = lambda t: re.sub(r"\s+", " ", t).replace("|", "\\|")
        lines.append(f"| {r['verdict']} | {key}: {cell(r['message'][:160])} | {cell(r['reason'])} | `{r['inputs'][0]}` |")
    if not results:
        lines.append("| - | no findings | | |")
    (out / "REPORT.md").write_text("\n".join(lines) + "\n")
    counts = {v: sum(r["verdict"] == v for r in results.values()) for v in ORDER}
    if PRIVATE in out.parents:
        write_summary(out.name, [f"{stats['execs']:,} pods, {stats['ran']:,} reached the kubelet." if stats else "",
                                 "Findings: " + (", ".join(f"{n} {v}" for v, n in counts.items() if n) or "none") + "."])
    print("\n" + (", ".join(f"{n} {v}" for v, n in counts.items() if n) or "no findings"))
    print(f"report: {os.path.relpath(out / 'REPORT.md')}")
    if counts["CONFIRMED"] or counts["OTHER SYMPTOM"]:
        return 1
    return 2 if counts["INCONCLUSIVE"] or stats and (stats["error"] or not stats["execs"]) else 0


# ----------------------------------------------------------- self-test ---

# Needs a ConfigMap, a Secret and a ServiceAccount that do not exist.
NEEDY = """
apiVersion: v1
kind: Pod
metadata: {name: needy}
spec:
  serviceAccountName: robot
  containers:
  - name: app
    image: registry.invalid/never/pull:1
    command: ["sh", "-c", "trap 'exit 0' TERM; test -n \\"$PW\\" && test -f /cfg/key && sleep 600 & wait"]
    env:
    - {name: PW, valueFrom: {secretKeyRef: {name: s, key: pw}}}
    volumeMounts: [{name: cfg, mountPath: /cfg}]
  volumes:
  - {name: cfg, configMap: {name: c}}
"""


def self_test():
    results = []

    def check(name, ok, detail=""):
        results.append(ok)
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"\n      {detail}" if detail else ""), flush=True)

    def seed(directory, name, text):
        (directory / f"{name}.yaml").write_text(text)
        subprocess.run([str(TOOL), "seed", "-o", str(directory / name), str(directory / f"{name}.yaml")],
                       check=True, capture_output=True)
        return next((directory / name).iterdir())

    with tempfile.TemporaryDirectory(prefix="kubefuzz-engine-") as tmp:
        tmp = Path(tmp)
        # Fuzzing must continue past the known bug, which the seed triggers at once.
        campaign = tmp / "campaign"
        (campaign / "corpus").mkdir(parents=True)
        known = ROOT / "findings-confirmed/status-update-aborted/fuzzer-input.bin"
        shutil.copy(known, campaign / "corpus")
        stats = fuzz(campaign, 20, 1, "status")
        dirs = [d.name for d in (campaign / "findings").iterdir()]
        check("fuzzing continues past a known bug", stats["execs"] > 1000 and stats["restarts"] == 0 and any(d.endswith("-known") for d in dirs),
              f"{stats['execs']} pods, {stats['restarts']} restarts, findings: {dirs}")

        # The same fuzzed status in a spec campaign is not a finding.
        spec = tmp / "spec"
        (spec / "artifacts").mkdir(parents=True)
        shutil.copy(known, spec / "artifacts/crash-1")
        with_status, without = triage(spec)[0], triage(spec, status="spec")[0]
        pod = sim.decode_input(spec / "artifacts/spec-crash-1")["pod"]
        check("spec mode drops the status from crash files",
              with_status and not without and pod["metadata"]["name"] == "nginx" and "initContainerStatuses" not in pod["status"],
              f"with status: {list(with_status)}, without: {list(without)}")

        # Planted panics, through the real fuzzer.
        canary_env = {"KUBEFUZZ_CANARY": "1"}

        def planted(name, seconds):
            d = tmp / f"fuzz-{name}"
            (d / "corpus").mkdir(parents=True)
            shutil.copy(seed(tmp, name, (ROOT / f"examples/{name}.yaml").read_text()), d / "corpus")
            return fuzz(d, seconds, 1, "spec", canary_env), triage(d, True, "spec")[0]

        stats, found = planted("canary-nil-deref", 12)
        kinds = {e["finding"]["kind"] for e in found.values()}
        check("a panic restarts the fuzzer, which then continues", stats["restarts"] >= 1 and not stats["error"]
              and stats["execs"] > 500 and "nil-pointer-dereference" in kinds, f"{stats['restarts']} restart(s), {stats['execs']} pods, {kinds}")
        stats, found = planted("canary-goroutine", 20)
        kinds = {e["finding"]["kind"] for e in found.values()}
        check("a panic in a kubelet goroutine is found, and a fuzzer that cannot start is an error",
              "nil-map-write" in kinds and "keeps dying" in stats["error"], f"{kinds}, error: {stats['error'][:40]}")

        def one(path, canary=False):
            d = tmp / f"one-{path.name}"
            (d / "artifacts").mkdir(parents=True)
            shutil.copy(path, d / "artifacts" / "crash-1")
            found, _ = triage(d, canary)
            return next(iter(found.values()))

        sim.cluster_up()
        evidence = tmp / "evidence"
        verdict, why, _ = verify(one(known), evidence)
        check("a real bug is recognised as known on the cluster", verdict == "KNOWN", f"{verdict}: {why}")

        # A planted harness-only crash: a false positive by construction.
        canary = seed(tmp, "canary", (ROOT / "examples/canary-nil-deref.yaml").read_text())
        verdict, why, _ = verify(one(canary, True), evidence, canary=True)
        check("a harness-only crash is not confirmed", verdict == "NOT REPRODUCED", f"{verdict}: {why}")

        res = replay(seed(tmp, "needy", NEEDY), evidence)
        check("a pod with missing references runs", res["verdict"] == "OK", f"{res['verdict']}: {res['rejected'] + res['notes']}")
    print(f"self-test: {sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


# ---------------------------------------------------------------- main ---

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--no-cluster", action="store_true", help="stop after the in-process triage")
        p.add_argument("--retry", action="store_true", help="verify again what the ledger already has")
        if name == "verify":
            p.add_argument("dir", type=Path)
        else:
            p.add_argument("--time", type=int, default=600, help="seconds to fuzz (default 600)")
            p.add_argument("--jobs", type=int, default=1, help="fuzzer processes (default 1; each needs a CPU and 0.5 GB)")
            p.add_argument("--status", choices=("spec", "status"), default="spec")
            p.add_argument("--out", type=Path, help="campaign folder; give an old one to continue it")
    sub.add_parser("ledger")
    sub.add_parser("self-test")
    a = ap.parse_args()
    if a.cmd == "ledger":
        for key, r in sorted(load_ledger().items(), key=lambda kv: ORDER.index(kv[1]["verdict"])):
            print(f"{r['verdict']:<14} {key}  {r['date']}\n               {r['reason']}")
        return 0
    if not TOOL.exists():
        raise sim.InfraError("build/kubefuzz is missing; run: make cli")
    if a.cmd == "self-test":
        return self_test()
    stats, status = None, "status"
    if a.cmd == "run":
        out = (a.out or private_dir() / time.strftime(f"campaign-%Y%m%d-%H%M%S-{a.status}")).resolve()
        print(f"fuzzing for {a.time}s with {a.jobs} process(es), {a.status} mode, in {os.path.relpath(out)}", flush=True)
        status = a.status
        stats = fuzz(out, a.time, a.jobs, status)
        # Kept in case triage or verification is interrupted.
        (out / "campaign.json").write_text(json.dumps({"status": status, "stats": stats}, indent=2))
        print(f"fuzzed {stats['execs']:,} pods, {stats['ran']:,} reached the kubelet, {stats['cov']:,} edges, "
              f"{stats['restarts']} restart(s). {stats['error']}", flush=True)
    else:
        out = a.dir.resolve()
        if not out.is_dir():
            ap.error(f"no such campaign: {out}")
        if (out / "campaign.json").exists():
            saved = json.loads((out / "campaign.json").read_text())
            status, stats = saved["status"], saved["stats"]
    return write_report(out, stats, verify_campaign(out, not a.no_cluster, a.retry, status))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except sim.InfraError as e:
        print("engine:", e, file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        sys.exit(130)
