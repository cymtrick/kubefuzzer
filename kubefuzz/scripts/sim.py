#!/usr/bin/env python3
"""Run manifests on a real, throwaway Kubernetes cluster (kind) and report
whether they crash or wedge any Kubernetes component.

    scripts/sim.py FILE_OR_DIR...     test manifests
    scripts/sim.py --replay INPUT...  replay fuzzer inputs (crash-*, fuzzer-input.bin)
                                      or a saved pod-as-kubelet-received.yaml
    scripts/sim.py --self-test        prove that the detectors work
    scripts/sim.py --down             delete the cluster

`kubefuzz check` runs the kubelet code in-process with fakes. This runs the
real kubelet, containerd and control plane. kubectl runs inside the node, so
neither ~/.kube/config nor any other cluster is ever touched.

Manifests run a few at a time (-j). Anything that looks like a finding is run
again alone, so a crash is not blamed on a neighbour. A finding that does not
come back alone is still reported, as NOT REPRODUCED, for the whole group. Manifests with cluster-wide objects or their own namespaces always
run alone.

Verdicts:
  CRASH        a component panicked (stack trace in its log)
  SUSPECT      a component restarted without a panic trace (OOM, lost lease...)
  STUCK        a pod will not terminate, or the API status contradicts containerd
  REJECTED     the apiserver refused at least one object
  NOT REACHED  no container started, so the config was not really tested
  OK           containers started and every component survived

Exit code: 0 = only OK/REJECTED, 1 = any finding (reproduced or not), 2 = inconclusive.
"""
import argparse
import copy
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLUSTER = "kubefuzz-sim"
NODE = CLUSTER + "-control-plane"
KUBECONFIG = ROOT / "build/sim/kubeconfig"
KIND = shutil.which("kind") or str(Path.home() / "go/bin/kind")
SYSTEM_NS = {"default", "kube-system", "kube-public", "kube-node-lease", "local-path-storage"}
REPLAY_IMAGE = "docker.io/library/busybox:1.36"
MIN_FREE_GB = 5   # observed on an 8 GB Mac: ~1 GB node image + 3 GB swap
GRACE = 5         # seconds pods get to stop
STUCK_AFTER = 25  # seconds beyond its grace period before a pod counts as stuck
MAX_GRACE = 60    # pods with a longer grace period are not judged as stuck

# Anchored to the line start, so that text from a manifest quoted inside an
# ordinary log line does not count as a panic.
PANIC = re.compile(
    r"^(panic: |fatal error: |SIG[A-Z]+: |unexpected fault address"
    r"|[EF]\d{4} .*\] \"?(Observed a panic|apiserver panic'd)"
    r"|.*http2?: panic serving)")
BLOCKED = {"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull",
           "CreateContainerConfigError", "CreateContainerError", "RunContainerError",
           "CrashLoopBackOff"}


FINDINGS = ("CRASH", "SUSPECT", "STUCK")  # worst first
case_id = itertools.count(1)


class InfraError(Exception):
    pass


def run(cmd, stdin=None, timeout=60, **popen):
    try:
        return subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                              errors="replace", timeout=timeout, **popen)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", f"timed out after {timeout}s")


def node(script, timeout=60):
    return run(["docker", "exec", NODE, "bash", "-c", script], timeout=timeout)


def kubectl(*args, stdin=None, timeout=60):
    return run(["docker", "exec", "-i", NODE, "kubectl", "--kubeconfig=/etc/kubernetes/admin.conf",
                "--request-timeout=20s", *args], stdin=stdin, timeout=timeout)


def wait_until(cond, timeout, every=1.0):
    end = time.time() + timeout
    while True:
        value = cond()
        if value or time.time() >= end:
            return value
        time.sleep(every)


# -------------------------------------------------------------- cluster ---

def cluster_exists():
    r = run([KIND, "get", "clusters"])
    if r.returncode:
        raise InfraError("kind failed (is Docker running?): " + r.stderr.strip())
    return CLUSTER in r.stdout.split()


def cluster_down():
    r = run([KIND, "delete", "cluster", "--name", CLUSTER, "--kubeconfig", str(KUBECONFIG)], timeout=120)
    if r.returncode:
        raise InfraError(r.stderr.strip())


def healthy():
    r = kubectl("get", "nodes", "-o", "json")
    if r.returncode:
        return False
    ready = any(c["type"] == "Ready" and c["status"] == "True"
                for n in json.loads(r.stdout)["items"] for c in n["status"].get("conditions", []))
    return ready and node("systemctl is-active kubelet containerd").returncode == 0


def cluster_up(image=None, recreate=False):
    if not cluster_exists():
        free = shutil.disk_usage(ROOT).free / 1e9
        if free < MIN_FREE_GB and not recreate:  # recreating reuses the space
            raise InfraError(f"only {free:.1f} GB of disk free; the cluster and the swap Docker causes "
                             f"on a small Mac need about {MIN_FREE_GB} GB")
        print(f"creating kind cluster {CLUSTER} ...", flush=True)
        KUBECONFIG.parent.mkdir(parents=True, exist_ok=True)
        cmd = [KIND, "create", "cluster", "--name", CLUSTER, "--kubeconfig", str(KUBECONFIG), "--wait", "120s"]
        r = run(cmd + (["--image", image] if image else []), timeout=600)
        if r.returncode:
            raise InfraError("kind create cluster failed:\n" + r.stderr)
    if run(["docker", "inspect", "-f", "{{.State.Running}}", NODE]).stdout.strip() != "true":
        run(["docker", "start", NODE])
    if not wait_until(healthy, 90):
        raise InfraError(f"cluster is not healthy; try: {sys.argv[0]} --down")


# --------------------------------------------------------- crash oracle ---

class Baseline:
    """State of every Kubernetes component before a manifest is applied."""

    def __init__(self):
        self.since = node("date -u +%Y-%m-%dT%H:%M:%S.%N").stdout.strip()
        self.cursor = {u: self._cursor(u) for u in ("kubelet", "containerd")}
        self.units = {u: self._unit(u) for u in self.cursor}
        self.system = self._system()
        if not self.since or not self.system or not all(self.cursor.values()):
            raise InfraError("could not read component state from the node")

    @staticmethod
    def _cursor(unit):
        m = re.search(r"-- cursor: (.+)", node(f"journalctl -u {unit} -n 1 --show-cursor").stdout)
        return m.group(1).strip() if m else ""

    @staticmethod
    def _unit(unit):
        out = node(f"systemctl show {unit} -p MainPID -p NRestarts -p ExecMainStatus").stdout
        return dict(l.split("=", 1) for l in out.splitlines() if "=" in l)

    @staticmethod
    def _system():
        """(pod, container) -> newest container in kube-system, read from containerd."""
        r = node("crictl ps -a -o json --label io.kubernetes.pod.namespace=kube-system")
        newest = {}
        for c in (json.loads(r.stdout).get("containers") or []) if r.returncode == 0 else []:
            key = (c["labels"]["io.kubernetes.pod.name"], c["metadata"]["name"])
            if key not in newest or int(c["createdAt"]) > int(newest[key]["createdAt"]):
                newest[key] = c
        return newest

    def start_kubelet(self):
        """Starts a kubelet the test stopped, without counting that as a restart."""
        node("systemctl start kubelet")
        self.units["kubelet"] = self._unit("kubelet")

    def logs(self, unit):
        return node(f"journalctl -u {unit} -o cat --after-cursor='{self.cursor[unit]}'").stdout

    def system_logs(self):
        """Container name -> its new log lines, for the kube-system containers."""
        # CRI log lines look like: "<RFC3339 time> stderr F <message>"
        out = node(f"cd /var/log/pods && awk -v t='{self.since}' '$1 > t {{print FILENAME \" \" $0}}' "
                   "kube-system_*/*/*.log").stdout
        logs, known = {}, {pod for pod, _ in self.system}
        for line in out.splitlines():
            m = re.match(r"kube-system_([^/_]+)_[^/]+/([^/]+)/\S+ \S+ \S+ \S ?(.*)", line)
            if m and m[1] in known:
                logs.setdefault(m[2], []).append(m[3])
        return {c: "\n".join(lines) for c, lines in logs.items()}

    def diff(self):
        """Returns (panics, restarts) since the baseline."""
        panics, restarts = [], []
        for unit, before in self.units.items():
            lines = self.logs(unit).splitlines()
            for i, line in enumerate(lines):
                if PANIC.match(line):
                    panics.append({"component": unit, "line": line[:400], "trace": lines[i:i + 60]})
            now = self._unit(unit)
            if now.get("MainPID") != before.get("MainPID"):
                restarts.append(f"{unit} restarted (pid {before.get('MainPID')} -> {now.get('MainPID')})")
        for component, text in self.system_logs().items():
            lines = text.splitlines()
            panics += [{"component": component, "line": line[:400], "trace": lines[i:i + 60]}
                       for i, line in enumerate(lines) if PANIC.match(line)]
        now = self._system()
        for key, before in self.system.items():
            after = now.get(key)
            if after and after["id"] != before["id"]:
                state = node(f"crictl inspect {before['id']} | grep -m1 exitCode").stdout.strip(" ,\n")
                restarts.append(f"{key[1]} restarted ({state or 'old container already removed'})")
        return panics, restarts


# ------------------------------------------------------------ manifests ---

def parse_manifest(text, ns):
    """Parses YAML with kubectl; objects in 'default' or no namespace go to ns."""
    r = kubectl("create", "--dry-run=client", "--validate=false", "-o", "json", "-f", "-", stdin=text)
    objs, i, out, dec = [], 0, r.stdout, json.JSONDecoder()
    while i < len(out):
        if out[i].isspace():
            i += 1
            continue
        obj, i = dec.raw_decode(out, i)
        objs += obj["items"] if obj.get("kind") == "List" else [obj]
    for o in objs:
        if o["metadata"].get("namespace") == "default":
            o["metadata"]["namespace"] = ns
        for s in o.get("subjects") or []:
            if s.get("namespace") == "default":
                s["namespace"] = ns
    return objs, [l for l in r.stderr.splitlines() if l.strip()] if r.returncode else []


def can_share(text):
    """True if every object lives in the namespace private to its own test."""
    objs, _ = parse_manifest(text, "private")
    return all(o["metadata"].get("namespace") == "private" for o in objs)


def as_list(objs):
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": objs})


def get_pods(namespaces, ignore=()):
    """Pods in the namespaces, or None if the API does not answer."""
    pods = []
    for ns in namespaces:
        r = kubectl("get", "pods", "-n", ns, "-o", "json")
        if r.returncode:
            return None
        pods += [p for p in json.loads(r.stdout)["items"] if p["metadata"]["uid"] not in ignore]
    return pods


def container_statuses(pod):
    st = pod.get("status", {})
    return (st.get("initContainerStatuses") or []) + (st.get("containerStatuses") or [])


def started(pod):
    """True if a main container has run (init containers alone do not count)."""
    def ran(state):
        end = state.get("terminated")
        return state.get("running") or (end and end.get("reason") not in ("StartError", "ContainerCannotRun"))
    return any(ran(c.get("state", {})) or ran(c.get("lastState", {})) for c in pod.get("status", {}).get("containerStatuses") or [])


def problems(pod):
    """Why a pod is not running, as reported by Kubernetes."""
    out = []
    st = pod.get("status", {})
    for c in container_statuses(pod):
        w = c.get("state", {}).get("waiting") or {}
        if w.get("reason") in BLOCKED:
            out.append(f"{c['name']}: {w['reason']}: {w.get('message', '')[:200]}")
    for c in st.get("conditions") or []:
        if c.get("reason") == "Unschedulable":
            out.append("unschedulable: " + c.get("message", "")[:200])
    if st.get("phase") == "Failed" and st.get("reason"):
        out.append(f"{st['reason']}: {st.get('message', '')[:200]}")
    return out


def settled(pod):
    st = pod.get("status", {})
    if st.get("phase") in ("Succeeded", "Failed") or problems(pod):
        return True
    return any(c["type"] == "Ready" and c["status"] == "True" for c in st.get("conditions") or [])


def crictl_containers(state):
    r = node(f"crictl ps -a -o json --state {state}")
    return (json.loads(r.stdout).get("containers") or []) if r.returncode == 0 else []


def stale_statuses(namespaces, ignore):
    """Containers whose API status contradicts containerd."""
    exited = {c["id"] for c in crictl_containers("exited")}
    running = crictl_containers("running")
    out = set()
    for p in get_pods(namespaces, ignore) or []:
        name, known = p["metadata"]["name"], set()
        st = p.get("status", {})
        for c in container_statuses(p) + (st.get("ephemeralContainerStatuses") or []):
            cid = c.get("containerID", "").split("//")[-1]
            known.add(cid)
            if c.get("state", {}).get("running") and cid in exited:
                out.add(f"{name}/{c['name']}: API says running, containerd says exited")
        for c in running:
            if c["labels"].get("io.kubernetes.pod.uid") == p["metadata"]["uid"] and c["id"] not in known:
                out.add(f"{name}/{c['metadata']['name']}: containerd runs {c['id'][:12]}, the API does not list it")
    return out


# --------------------------------------------------------------- replay ---

def decode_input(path):
    """Fuzzer input or saved pod -> {"pod": manifest, "objects": what it refers to, ...}."""
    if path.suffix in (".yaml", ".yml", ".json"):
        text = path.read_text(errors="replace")
        if not re.search(r"^kind:", text, re.M) and path.suffix != ".json":
            text = "apiVersion: v1\nkind: Pod\n" + text
        return {"pod": text, "objects": [], "update": False}
    tool = ROOT / "build/kubefuzz"
    if not tool.exists():
        raise InfraError("build/kubefuzz is missing; run: make cli")
    r = run([str(tool), "export", str(path)])
    if r.returncode:
        raise InfraError(f"{path}: {r.stderr.strip()[:300]}")
    return json.loads(r.stdout)


def as_text(pod):
    return pod if isinstance(pod, str) else json.dumps(pod)


def prepare_replay(pod, ns):
    """Splits a saved pod into (pod to create, status to write, control pod or None).

    Only what ties the pod to the harness is removed. The spec is untouched
    except for nodeName.
    """
    status = pod.pop("status", None) or {}
    meta = pod["metadata"]
    for key in ("kubernetes.io/config.seen", "kubernetes.io/config.source"):  # set by the harness
        (meta.get("annotations") or {}).pop(key, None)
    for field in ("uid", "resourceVersion", "creationTimestamp", "deletionTimestamp",
                  "deletionGracePeriodSeconds", "generation", "managedFields", "selfLink",
                  "ownerReferences"):  # the garbage collector deletes pods with unknown owners
        meta.pop(field, None)
    meta["namespace"] = ns
    if not meta.get("name") and meta.get("generateName"):
        meta["name"] = meta["generateName"] + "kf7q2"  # same as the harness
    pod["spec"]["nodeName"] = NODE
    containers = (pod["spec"].get("containers") or []) + (pod["spec"].get("initContainers") or [])
    if pod["spec"].get("hostNetwork") or any(p.get("hostPort") for c in containers for p in c.get("ports") or []):
        return pod, status, None  # two copies would fight over the host port
    control = copy.deepcopy(pod)
    control["metadata"]["name"] = meta.get("name", "pod")[:55].rstrip("-.") + "-control"
    return pod, status, control


def replay_image(pod, res):
    """Runs every container from an image that is already on the node.

    Fuzzed image names must never be pulled. "-updated" is the tag that the
    harness gives an image in its update step.
    """
    node(f"ctr -n k8s.io images ls -q | grep -qx {REPLAY_IMAGE} || crictl pull {REPLAY_IMAGE}; "
         f"ctr -n k8s.io images tag {REPLAY_IMAGE} {REPLAY_IMAGE}-updated", timeout=120)
    changed = set()
    for kind in ("initContainers", "containers", "ephemeralContainers"):
        for c in pod["spec"].get(kind) or []:
            if c.get("image") != REPLAY_IMAGE or c.get("imagePullPolicy") == "Always":
                changed.add(c.get("image", ""))
            c["image"], c["imagePullPolicy"] = REPLAY_IMAGE, "IfNotPresent"
    if changed:
        res["notes"].append(f"images replaced by {REPLAY_IMAGE.split('/')[-1]}: {', '.join(sorted(changed))[:200]}")


def create_objects(objects, ns, res):
    """Creates the ConfigMaps, Secrets and ServiceAccounts a replayed pod needs."""
    for o in objects:
        o["metadata"]["namespace"] = ns
        o["metadata"].pop("creationTimestamp", None)
    if objects:
        r = kubectl("create", "-f", "-", stdin=as_list(objects))
        if r.returncode:
            res["notes"].append("some referenced objects could not be created: " + r.stderr.strip()[:300])
        for o in objects:
            if o["kind"] == "ServiceAccount":
                wait_until(lambda: kubectl("get", "sa", o["metadata"]["name"], "-n", ns).returncode == 0, 10, 0.3)


def update_replay(pods):
    """The harness's update step: a new label and a new image for every container."""
    for p in pods:
        kubectl("patch", "pod", p["metadata"]["name"], "-n", p["metadata"]["namespace"], "--type=strategic", "-p", json.dumps({
            "metadata": {"labels": {"kubefuzz.io/updated": "true"}},
            "spec": {"containers": [{"name": c["name"], "image": REPLAY_IMAGE + "-updated"} for c in p["spec"]["containers"]]}}))


def symptoms(pod, planted):
    """The harness's invariants (checkInvariants), checked on a live pod.

    planted is the status the pod had before the kubelet first saw it.
    """
    st, spec, out = pod.get("status", {}), pod["spec"], set()
    if st == planted:
        # The kubelet has not written anything. That is only wrong if it
        # started the pod.
        r = node(f"crictl pods -q --label io.kubernetes.pod.uid={pod['metadata']['uid']}")
        return {"no-status"} if r.stdout.strip() else set()
    if st.get("phase", "") not in ("Pending", "Running", "Succeeded", "Failed", "Unknown", ""):
        out.add("unknown-phase")
    for field, kind in (("containerStatuses", "containers"), ("initContainerStatuses", "initContainers")):
        names, seen = {c["name"] for c in spec.get(kind) or []}, set()
        for c in st.get(field) or []:
            if c["name"] not in names:
                out.add("status-not-in-spec")
            if c["name"] in seen:
                out.add("duplicate-status")
            seen.add(c["name"])
            if len(c.get("state") or {}) > 1:
                out.add("several-states")
    return out


def create_replay(pod, status, control, ns, base, res):
    """Gives a stopped kubelet a new pod that already has the saved status."""
    name = pod["metadata"].get("name", "")
    node("systemctl stop kubelet")
    try:
        r = kubectl("create", "-f", "-", stdin=json.dumps(pod))
        if r.returncode:
            res["rejected"] += [l[:400] for l in r.stderr.splitlines() if l.strip()]
            return False
        if control:
            r = kubectl("create", "-f", "-", stdin=json.dumps(control))
            if r.returncode:
                res["notes"].append("no control pod: " + r.stderr.strip()[:300])
        live = json.loads(kubectl("get", "pod", name, "-n", ns, "-o", "json").stdout)
        # qosClass is immutable and computed by the server; the harness
        # recomputes a fuzzed value in the same way.
        qos = live["status"].get("qosClass")
        live["status"] = {**status, "qosClass": qos} if qos else status
        r = kubectl("replace", "--subresource=status", "-f", "-", stdin=json.dumps(live))
        if r.returncode:
            res["rejected"].append("the saved status is refused by pods/status: " + r.stderr.strip()[:400])
        for p in get_pods([ns]) or []:
            res["planted"][p["metadata"]["name"]] = p["status"]
    finally:
        base.start_kubelet()
    return True


def replay_settled(pods):
    """Settled according to the API, or running according to containerd."""
    up = {c["labels"].get("io.kubernetes.pod.uid") for c in crictl_containers("running")}
    return all(settled(p) or (p["metadata"]["uid"] in up and not p["metadata"]["name"].endswith("-control"))
               for p in pods)


# ------------------------------------------------------------- one case ---

def run_case(name, text, settle, outdir, hook=None, replay=False, objects=(), update=False):
    t0 = time.time()
    ns = f"sim-{int(t0) % 10**7}-{next(case_id)}"
    res = {"name": name, "rejected": [], "stuck": [], "notes": [], "pods": 0, "started": 0,
           "planted": {}, "symptoms": [], "control_symptoms": []}
    objs, errors = parse_manifest(text, ns)
    no_crd = [e for e in errors if "no matches for kind" in e]
    res["rejected"] = [e for e in errors if e not in no_crd and "ensure CRDs are installed" not in e]
    res["notes"] += [f"needs a CRD that is not installed in the cluster: {e[:200]}" for e in no_crd]

    control = None
    if replay and objs:
        if objs[0]["kind"] != "Pod":
            raise InfraError(f"{name}: --replay needs a Pod, not a {objs[0]['kind']}")
        replay_image(objs[0], res)
        pod, status, control = prepare_replay(objs[0], ns)
        objs = [pod] + ([control] if control else [])
        if "\ufffd" in json.dumps(status, ensure_ascii=False) + json.dumps(pod, ensure_ascii=False):
            res["notes"].append("the input holds bytes that are not UTF-8; they are sent as U+FFFD")

    # Namespaces used by the manifest must exist; those it defines come first.
    wanted = {o["metadata"]["namespace"] for o in objs if o["metadata"].get("namespace")} | {ns}
    existing = set(kubectl("get", "ns", "-o", "name").stdout.replace("namespace/", "").split())
    if not existing:
        raise InfraError("the apiserver does not answer")
    new_ns = sorted(wanted - existing)
    for n in new_ns:
        kubectl("create", "ns", n)
        if not wait_until(lambda: kubectl("get", "sa", "default", "-n", n).returncode == 0, 20, 0.3):
            raise InfraError(f"namespace {n} did not become usable")
    ignore = {p["metadata"]["uid"] for p in get_pods(wanted) or []}
    create_objects(list(objects), ns, res)
    base = Baseline()

    # Apply.
    applied = False
    if objs and replay:
        applied = create_replay(pod, status, control, ns, base, res)
    elif objs:
        r = kubectl("apply", "--server-side", "--force-conflicts", "-f", "-", stdin=as_list(objs))
        if r.returncode:
            res["rejected"] += [l[:400] for l in r.stderr.splitlines() if l.strip() and not l.startswith("Warning")]
        applied = bool(r.stdout.strip())  # one line per accepted object
        for o in objs:  # a CronJob would otherwise never run within the test
            if o["kind"] == "CronJob":
                cj = o["metadata"]
                kubectl("create", "job", "sim-now-" + cj["name"][:40], "--from=cronjob/" + cj["name"], "-n", cj["namespace"])

    # Wait for the pods to settle: the same settled set in 3 polls in a row.
    stable, last, pods, begin = 0, None, [], time.time()
    while applied and time.time() - begin < settle:
        now = get_pods(wanted, ignore)
        if now is not None:
            pods = now
            key = sorted((p["metadata"]["uid"], p["status"].get("phase", "")) for p in pods)
            done = (replay_settled(pods) if replay else all(settled(p) for p in pods)) and (pods or time.time() - begin > 6)
            stable = stable + 1 if done and key == last else 0
            last = key
            if stable >= 3:
                break
        time.sleep(1)
    if hook:
        hook(ns, base)
        pods = get_pods(wanted, ignore) or pods
    res["pods"], res["started"] = len(pods), sum(started(p) for p in pods)
    for p in pods:
        res["notes"] += [f"{p['metadata']['name']}: {m}" for m in problems(p)]
        if not settled(p):
            res["notes"].append(f"{p['metadata']['name']}: still {p['status'].get('phase')} and not Ready after {settle}s")
    if objs and not pods and not res["rejected"]:
        ev = kubectl("get", "events", "-n", ns, "--field-selector=type=Warning",
                     "-o", "jsonpath={range .items[*]}{.reason}: {.message}{\"\\n\"}{end}").stdout
        res["notes"] += ["no pods were created"] + sorted(set(ev.splitlines()))[:5]

    # A stale status only counts if it is still stale 12 s later (the kubelet
    # normally publishes status changes within 10 s).
    def look():
        """Symptoms per replayed pod."""
        found = {p["metadata"]["name"]: symptoms(p, res["planted"].get(p["metadata"]["name"]))
                 for p in (get_pods(wanted, ignore) or [] if replay else [])}
        return {(name, s) for name, group in found.items() for s in group}

    def observe():
        stale, seen = stale_statuses(wanted, ignore), look()
        if stale or seen:
            time.sleep(12)
            stale &= stale_statuses(wanted, ignore)
            seen &= look()
        res["stuck"] += sorted(stale - set(res["stuck"]))
        for name, s in sorted(seen):
            key = "control_symptoms" if control and name == control["metadata"]["name"] else "symptoms"
            res[key] += [s] if s not in res[key] else []

    observe()
    if applied and update and not res["symptoms"]:
        update_replay(pods)
        time.sleep(8)
        observe()

    # Delete. Controllers go first and orphan their pods, so that the pods can
    # be deleted with a short grace period instead of the one in the manifest.
    doomed = [o for o in objs if not (o["kind"] == "Namespace" and o["metadata"]["name"] in SYSTEM_NS)]
    if applied:
        for n in new_ns:
            kubectl("delete", "cronjob,job,deploy,rs,sts,ds,rc", "--all", "-n", n, "--cascade=orphan", "--wait=false")
        # Pods are deleted below with the short grace period. Namespaces go
        # last, because deleting one also deletes its pods.
        rest = [o for o in doomed if o["kind"] not in ("Pod", "Namespace")]
        if rest:
            kubectl("delete", "--ignore-not-found", "--wait=false", "-f", "-", stdin=as_list(rest))
    left, grace, deadline = pods, {}, {}
    while applied:
        now = get_pods(wanted, ignore)
        if now is not None:
            left = now
        for p in left:
            meta = p["metadata"]
            if meta["uid"] in deadline:
                continue
            if meta.get("deletionTimestamp"):  # already being deleted by its owner
                g = meta.get("deletionGracePeriodSeconds") or 0
            else:
                g = GRACE
                kubectl("delete", "pod", meta["name"], "-n", meta["namespace"],
                        f"--grace-period={g}", "--wait=false", "--ignore-not-found")
            grace[meta["uid"]] = g
            deadline[meta["uid"]] = time.time() + min(g, MAX_GRACE) + STUCK_AFTER
        if all(time.time() > deadline[p["metadata"]["uid"]] for p in left):
            break
        time.sleep(1)
    for p in left:
        meta, g = p["metadata"], grace.get(p["metadata"]["uid"], 0)
        if meta.get("finalizers"):
            res["notes"].append(f"{meta['name']}: held by its own finalizers {meta['finalizers']}")
        elif g > MAX_GRACE:
            res["notes"].append(f"{meta['name']}: {g}s grace period, termination not judged")
        else:
            res["stuck"].append(f"{meta['name']}: still Terminating {STUCK_AFTER}s after its {g}s grace period ended")

    if replay:
        dropped = [l for l in base.logs("kubelet").splitlines() if "Status update on pod aborted" in l and f'"{ns}/' in l]
        if dropped:
            res["notes"].append(f"kubelet dropped {len(dropped)} status updates: {dropped[-1][:300]}")
        if control and any(m.startswith(control["metadata"]["name"]) for m in res["stuck"]):
            res["notes"].append("the control pod is stuck too, so the saved status is NOT the cause")
    res["panics"], res["restarts"] = base.diff()
    if res["panics"]:
        res["verdict"] = "CRASH"
    elif res["restarts"]:
        res["verdict"] = "SUSPECT"
    elif res["stuck"] or res["symptoms"] or res["control_symptoms"]:
        res["verdict"] = "STUCK"
    elif res["rejected"]:
        res["verdict"] = "REJECTED"
    elif no_crd or not res["started"] or res["started"] < res["pods"]:
        res["verdict"] = "NOT REACHED"
    else:
        res["verdict"] = "OK"

    if res["verdict"] in FINDINGS:
        d = outdir / re.sub(r"[^\w.-]+", "_", "_".join(Path(name).parts[-2:]))
        d.mkdir(parents=True, exist_ok=True)
        (d / "manifest.yaml").write_text(text)
        (d / "report.json").write_text(json.dumps(res, indent=2))
        (d / "pods.json").write_text(json.dumps(left or pods, indent=2))
        for unit in base.units:
            (d / f"{unit}.log").write_text(base.logs(unit))
        for component, log in base.system_logs().items():
            (d / f"{component}.log").write_text(log)
        res["saved"] = os.path.relpath(d)

    # Leave a clean, healthy cluster for the next manifest.
    for p in left:
        meta = p["metadata"]
        if meta.get("finalizers"):
            kubectl("patch", "pod", meta["name"], "-n", meta["namespace"], "--type=merge",
                    "-p", '{"metadata":{"finalizers":null}}')
        kubectl("delete", "pod", meta["name"], "-n", meta["namespace"], "--force", "--grace-period=0", "--wait=false")
    leftovers = [o for o in doomed if o["kind"] == "Namespace"]
    if leftovers:
        kubectl("delete", "--ignore-not-found", "--wait=false", "-f", "-", stdin=as_list(leftovers))
    kubectl("delete", "ns", *new_ns, "--wait=false", "--ignore-not-found")
    res["seconds"] = round(time.time() - t0, 1)
    return res


COLOR = {"CRASH": "1;31", "SUSPECT": "1;33", "STUCK": "1;35", "REJECTED": "33", "NOT REACHED": "33", "OK": "32"}


def show(res):
    v = res["verdict"]
    label = f"\033[{COLOR[v]}m{v}\033[0m" if sys.stdout.isatty() else v
    print(f"{label:<12} {res['name']}  ({res['started']}/{res['pods']} pods started, {res['seconds']}s)")
    for p in res["panics"][:3]:
        print(f"    panic in {p['component']}: {p['line']}")
    for title in ("restarts", "stuck", "rejected", "notes"):
        for m in res[title][:6]:
            print(f"    {m}")
    if res["symptoms"] or res["control_symptoms"]:
        print(f"    broken invariants: {', '.join(res['symptoms']) or 'none'} (control pod: {', '.join(res['control_symptoms']) or 'none'})")
    if res.get("saved"):
        print(f"    evidence: {res['saved']}")
    sys.stdout.flush()


# ------------------------------------------------------------ self-test ---

def sleeper(name, seconds, policy="Always"):
    return f"""
apiVersion: v1
kind: Pod
metadata: {{name: {name}}}
spec:
  restartPolicy: {policy}
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh", "-c", "trap 'exit 0' TERM; sleep {seconds} & wait"]
---"""


# Ignores SIGTERM, so it is only gone after its full grace period.
STUBBORN = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: stubborn}
spec:
  replicas: 2
  selector: {matchLabels: {a: b}}
  template:
    metadata: {labels: {a: b}}
    spec:
      containers:
      - {name: app, image: "busybox:1.36", command: [sleep, "900"]}
"""


def abort_components(_ns, _base):
    old = Baseline._system()
    node("pkill -ABRT -x kube-scheduler")
    wait_until(lambda: any(k[1] == "kube-scheduler" and v["id"] != old[k]["id"]
                           for k, v in Baseline._system().items() if k in old), 30)
    node("systemctl kill -s ABRT --kill-whom=main kubelet")
    time.sleep(3)
    wait_until(healthy, 40)


def plant_ghost_status(ns, base):
    """findings-confirmed/status-update-aborted, on a real cluster."""
    node("systemctl stop kubelet")
    try:
        kubectl("patch", "pod", "ghost", "-n", ns, "--subresource=status", "--type=merge", "-p", json.dumps(
            {"status": {"initContainerStatuses": [{
                "name": "ghost", "image": "x", "imageID": "", "ready": False, "restartCount": 0,
                "state": {"waiting": {"reason": "PodInitializing"}}}]}}))
    finally:
        base.start_kubelet()
    wait_until(lambda: any(p["metadata"]["name"] == "control" and p["status"].get("phase") == "Succeeded"
                           for p in get_pods([ns]) or []), 40)


def self_test(outdir):
    bad_name = sleeper("Broken_Name", 60)
    missing = sleeper("no-image", 60).replace("busybox:1.36", "localhost:1/missing:1")
    cases = [
        ("healthy pod", sleeper("fine", 600), None, lambda r: r["verdict"] == "OK"),
        ("deployment that ignores SIGTERM", STUBBORN, None, lambda r: r["verdict"] == "OK"),
        ("invalid pod", bad_name, None, lambda r: r["verdict"] == "REJECTED"),
        ("missing image", missing, None, lambda r: r["verdict"] == "NOT REACHED"),
        ("kubelet and scheduler aborted", sleeper("victim", 600), abort_components,
         lambda r: r["verdict"] == "CRASH" and {p["component"] for p in r["panics"]} == {"kubelet", "kube-scheduler"}),
        ("ghost init status (known kubelet bug)", sleeper("ghost", 12, "Never") + sleeper("control", 12, "Never"),
         plant_ghost_status,
         lambda r: r["verdict"] == "STUCK" and any(s.startswith("ghost") for s in r["stuck"]) and not any(s.startswith("control") for s in r["stuck"])),
    ]
    failed = 0

    def report(case, res):
        nonlocal failed
        show(res)
        ok = case[3](res)
        failed += not ok
        print(f"    self-test: {'PASS' if ok else 'FAIL'}", flush=True)

    *harmless, crash, ghost = cases
    report(crash, run_case(crash[0], crash[1], 30, outdir, crash[2]))
    if not wait_until(healthy, 60):
        raise InfraError("cluster did not recover")
    # The ghost case mostly waits. Once it no longer touches the kubelet, the
    # harmless cases run next to it.
    kubelet_free = threading.Event()

    def ghost_hook(ns, base):
        ghost[2](ns, base)
        kubelet_free.set()

    with ThreadPoolExecutor(len(cases)) as pool:
        slow = pool.submit(run_case, ghost[0], ghost[1], 30, outdir, ghost_hook)
        while not kubelet_free.wait(0.5) and not slow.done():
            pass
        if not wait_until(healthy, 60):
            raise InfraError("cluster did not recover")
        quick = [pool.submit(run_case, c[0], c[1], 30, outdir) for c in harmless]
        for case, future in zip([*harmless, ghost], [*quick, slow]):
            report(case, future.result())
    print(f"self-test: {len(cases) - failed}/{len(cases)} passed")
    return 1 if failed else 0


# ----------------------------------------------------------------- main ---

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="manifest files or directories")
    ap.add_argument("--settle", type=int, default=45, help="max seconds to wait for pods to start (default 45)")
    ap.add_argument("-j", "--jobs", type=int, default=3, help="manifests to run at the same time (default 3)")
    ap.add_argument("--image", help="kindest/node image, to test another Kubernetes version (new clusters only)")
    ap.add_argument("--replay", action="store_true", help="the paths are fuzzer inputs or saved pods")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--down", action="store_true", help="delete the cluster")
    a = ap.parse_args()
    if a.down:
        cluster_down()
        return 0
    files = []
    for p in map(Path, a.paths):
        files += sorted(f for f in p.rglob("*") if f.suffix in (".yaml", ".yml", ".json")) if p.is_dir() else [p]
    if not files and not a.self_test:
        ap.error("give at least one manifest, --self-test or --down")
    for f in files:
        if not f.is_file():
            ap.error(f"no such file: {f}")

    inputs = {f: decode_input(f) for f in files} if a.replay else {}
    cluster_up(a.image)
    outdir = ROOT / "runs" / time.strftime("sim-%Y%m%d-%H%M%S")
    if a.self_test:
        return self_test(outdir)
    texts = {f: as_text(inputs[f]["pod"]) if a.replay else f.read_text() for f in files}
    verdicts, suspicious, lost, final = [], [], 0, {}

    def recover():
        if not wait_until(healthy, 60):
            print("    cluster did not recover, recreating it", flush=True)
            cluster_down()
            cluster_up(a.image, recreate=True)

    def test(f, evidence=outdir):
        extra = {k: inputs[f][k] for k in ("objects", "update")} if a.replay else {}
        return run_case(str(f), texts[f], a.settle, evidence, replay=a.replay, **extra)

    def finish(res):
        show(res)
        verdicts.append(res["verdict"])
        final[res["name"]] = res["verdict"]

    with ThreadPoolExecutor(max(1, a.jobs)) as pool:
        shareable = dict(zip(files, pool.map(lambda f: can_share(texts[f]), files)))
        together = [f for f in files if shareable[f]] if a.jobs > 1 and not a.replay else []  # replays stop the kubelet
        alone = [f for f in files if f not in together]
        for i in range(0, len(together), max(1, a.jobs)):
            batch = together[i:i + a.jobs]
            evidence = outdir / f"batch-{i // a.jobs + 1}"
            results = list(pool.map(lambda f: test(f, evidence), batch))
            bad = [res["verdict"] for res in results if res["verdict"] in FINDINGS]
            if bad and len(batch) > 1:
                suspicious.append((min(bad, key=FINDINGS.index), batch, results, evidence))
            for f, res in zip(batch, results):
                if res["verdict"] in FINDINGS and len(batch) > 1:
                    print(f"{res['verdict']} seen while testing {f} with others, running it alone", flush=True)
                    alone.append(f)
                else:
                    finish(res)
            recover()
    for f in alone:
        finish(test(f))
        recover()
    for verdict, batch, results, evidence in suspicious:
        as_bad = FINDINGS[:FINDINGS.index(verdict) + 1]
        if not any(final[str(f)] in as_bad for f in batch):
            lost += 1
            print(f"NOT REPRODUCED {verdict} seen while these ran together, but not alone: "
                  + ", ".join(map(str, batch)))
            for line in sorted({p["component"] + ": " + p["line"] for res in results for p in res["panics"]}
                               | {m for res in results for m in res["restarts"] + res["stuck"]})[:6]:
                print("    " + line)
            print(f"    evidence: {os.path.relpath(evidence)}")
    print("\n" + ", ".join(f"{verdicts.count(v)} {v}" for v in COLOR if v in verdicts)
          + (f", {lost} NOT REPRODUCED" if lost else ""))
    if lost or set(verdicts) & set(FINDINGS):
        return 1
    return 2 if "NOT REACHED" in verdicts else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except InfraError as e:
        print("sim:", e, file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        sys.exit(130)
