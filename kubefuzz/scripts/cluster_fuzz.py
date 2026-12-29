#!/usr/bin/env python3
"""Stage R: give the objects that the API fuzzer found valid to a real cluster.

    scripts/cluster_fuzz.py [--corpus DIR] [--time 600] [--batch 40]
    scripts/cluster_fuzz.py --self-test    crash a real component, find the object
    scripts/cluster_fuzz.py --logic-test   the same without a cluster

Objects are created in batches in a throwaway kind cluster, and deleted again. If
a component panics or restarts, the batch is split until the object that causes
it is left. Findings go to private-findings/ (not in git). See docs/SPEC.md.
"""
import argparse
import collections
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import engine
import sim

ROOT = sim.ROOT
BINARY = ROOT / "build/kubefuzz-api.test"
MAX_PODS = 20  # per batch
MARKER = "kubefuzz-crash-marker"  # self-test only

# Kinds that break or lock up a cluster by doing what they are meant to do.
EXCLUDED = {
    "MutatingWebhookConfiguration": "can block every write",
    "ValidatingWebhookConfiguration": "can block every write",
    "ValidatingAdmissionPolicyBinding": "can block every write",
    "MutatingAdmissionPolicyBinding": "can block every write",
    "APIService": "can take over an API group",
    "FlowSchema": "can starve the components' own requests",
    "PriorityLevelConfiguration": "can starve the components' own requests",
    "ServiceCIDR": "changes the network of the cluster",
    "StorageVersion": "blocks writes until API servers agree",
    "Node": "the node controller evicts pods from nodes that do not exist",
    "Namespace": "slow to delete; each batch has its own",
}
# Settings that give a pod access to the node, which is a container on this machine.
HOST = {"hostPath", "hostNetwork", "hostPID", "hostIPC", "privileged", "procMount", "externalIPs"}


def reaches_host(value):
    if isinstance(value, dict):
        return any((k in HOST and v) or reaches_host(v) for k, v in value.items())
    return isinstance(value, list) and any(map(reaches_host, value))


def set_images(value):
    """Fuzzed image names must never be pulled."""
    if isinstance(value, list):
        for v in value:
            set_images(v)
    elif isinstance(value, dict):
        for kind in ("initContainers", "containers", "ephemeralContainers"):
            for c in value.get(kind) or [] if isinstance(value.get(kind), list) else []:
                if isinstance(c, dict) and "image" in c:
                    c["image"], c["imagePullPolicy"] = sim.REPLAY_IMAGE, "IfNotPresent"
        for v in value.values():
            set_images(v)


def select(objects, served):
    """Returns (objects to run, why others were left out)."""
    out, skipped, seen = [], collections.Counter(), set()
    for o in objects:
        key = json.dumps(o, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        if o["kind"] in EXCLUDED:
            skipped[f"{o['kind']}: {EXCLUDED[o['kind']]}"] += 1
        elif (o["apiVersion"], o["kind"]) not in served:
            skipped[f"{o['apiVersion']} {o['kind']}: not served by this cluster"] += 1
        elif reaches_host(o):
            skipped["reaches the node (host path, host network, privileged, external IP)"] += 1
        else:
            o = json.loads(key)
            set_images(o)
            out.append(o)
    return out, skipped


def batches(objects, size):
    """Splits the objects so that each kind is spread over all batches."""
    by_kind = collections.defaultdict(list)
    for o in objects:
        by_kind[o["kind"]].append(o)
    mixed, groups = [], list(by_kind.values())
    while groups:
        mixed += [g.pop() for g in groups]
        groups = [g for g in groups if g]
    return [mixed[i:i + size] for i in range(0, len(mixed), size)]


def prepare(objects, ns, namespaced):
    """Copies for one batch: in its namespace, with names that do not collide."""
    out, names = [], set()
    for i, o in enumerate(objects):
        o = json.loads(json.dumps(o))
        meta = o["metadata"]
        for k in ("uid", "resourceVersion", "creationTimestamp", "deletionTimestamp", "generation"):
            meta.pop(k, None)
        meta.pop("namespace", None)
        if namespaced[(o["apiVersion"], o["kind"])]:
            meta["namespace"] = ns
        if (o["kind"], meta.get("name")) in names:
            meta["name"] = f"{meta['name'][:50]}-{i}"
        names.add((o["kind"], meta.get("name")))
        out.append(o)
    return out


def narrow(objects, crashes):
    """The smallest group found by halving that still makes crashes() true."""
    while len(objects) > 1:
        half = len(objects) // 2
        for part in (objects[:half], objects[half:]):
            if crashes(part):
                objects = part
                break
        else:
            break  # it takes objects from both halves
    return objects


def hunt(cluster, todo, out, end):
    """Runs all batches. Returns the counts and the findings."""
    stats, findings = collections.Counter(), []
    for n, batch in enumerate(todo):
        if time.time() > end:
            stats["batches not run"] = len(todo) - n
            break
        res = cluster.run(batch)
        stats["batches"] += 1
        for k in ("created", "rejected"):
            stats[k] += res[k]
        if not res["events"]:
            continue
        print(f"batch {n + 1}: {len(res['events'])} event(s), looking for the object", flush=True)
        group = narrow(batch, lambda part: bool(cluster.run(part)["events"]))
        again = cluster.run(group)  # once more, alone
        f = {"events": res["events"], "again": again["events"], "objects": group,
             "verdict": "NOT REPRODUCED" if not again["events"] else "CONFIRMED" if len(group) == 1 else "GROUP"}
        findings.append(f)
        d = out / f"finding-{len(findings)}"
        d.mkdir(mode=0o700, parents=True)
        (d / "report.json").write_text(json.dumps(f, indent=2))
        (d / "batch.json").write_text(sim.as_list(batch))
        (d / "objects.json").write_text(sim.as_list(group))
    return stats, findings


class Cluster:
    """The kind cluster of sim.py."""

    def __init__(self, settle, hook=None):
        self.settle, self.hook, self.n = settle, hook, 0
        sim.cluster_up()
        r = sim.node(f"ctr -n k8s.io images ls -q | grep -qx {sim.REPLAY_IMAGE} || crictl pull {sim.REPLAY_IMAGE}", timeout=120)
        if r.returncode:
            raise sim.InfraError("cannot get the test image: " + r.stderr[:300])
        self.namespaced = {}
        for flag in ("true", "false"):
            # columns: name, short names (may be empty), apiVersion, namespaced, kind
            r = sim.kubectl("api-resources", f"--namespaced={flag}", "--verbs=create,delete", "--no-headers")
            for l in r.stdout.splitlines():
                version, _, kind = l.split()[-3:]
                self.namespaced[(version, kind)] = flag == "true"
        if ("v1", "Pod") not in self.namespaced:
            raise sim.InfraError("cannot list the types of the cluster")

    def run(self, objects):
        self.n += 1
        ns = f"kf-{int(time.time()) % 10**7}-{self.n}"
        objs = prepare(objects, ns, self.namespaced)
        self._must("create", "ns", ns)
        if not sim.wait_until(lambda: sim.kubectl("get", "sa", "default", "-n", ns).returncode == 0, 20, 0.3):
            raise sim.InfraError(f"namespace {ns} did not become usable")
        # One object may ask for thousands of pods, which is not a bug but would
        # flood this machine.
        self._must("create", "quota", "kubefuzz", f"--hard=pods={MAX_PODS}", "-n", ns)
        base = sim.Baseline()
        r = sim.kubectl("create", "--validate=false", "-f", "-", stdin=sim.as_list(objs), timeout=120)
        created = [l[:-len(" created")] for l in r.stdout.splitlines() if l.endswith(" created")]
        if self.hook:
            self.hook(objs)
        time.sleep(self.settle)
        self._delete(created, {o["metadata"].get("name") for o in objs if o["metadata"].get("finalizers")}, ns)
        time.sleep(2)
        events = []
        if not sim.wait_until(sim.healthy, 90):
            events.append("the cluster did not become healthy again within 90 s")
        try:
            panics, restarts = base.diff()
            events += [f"{p['component']}: {p['line']}" for p in panics] + restarts
        except (ValueError, KeyError) as e:
            events.append(f"the state of the components cannot be read: {e}")
        if events and not sim.healthy():
            print("    recreating the cluster", flush=True)
            sim.cluster_down()
            sim.cluster_up(recreate=True)
        return {"created": len(created), "rejected": len(objs) - len(created), "events": events}

    @staticmethod
    def _must(*args):
        r = sim.kubectl(*args)
        if r.returncode:
            raise sim.InfraError(f"kubectl {' '.join(args)}: {r.stderr.strip()[:300]}")

    @staticmethod
    def _delete(created, finalized, ns):
        """created: "type/name" as printed by kubectl. Only those are deleted, since a
        fuzzed name can also be the name of something the cluster needs."""
        flags = ["--ignore-not-found", "--wait=false", "-n", ns]
        for c in created:  # fuzzed finalizers would keep an object forever
            if c.split("/", 1)[1] in finalized:
                sim.kubectl("patch", c, "-n", ns, "--type=merge", "-p", '{"metadata":{"finalizers":null}}')
        if created:
            sim.kubectl("delete", *flags, *created, timeout=120)
        sim.kubectl("delete", "pods", "--all", "--force", "--grace-period=0", *flags)
        sim.kubectl("delete", "ns", ns, "--ignore-not-found", "--wait=false")


def export(corpus, out):
    """Accepted objects of a corpus, by running it through the API harness once."""
    if not BINARY.exists():
        raise sim.InfraError("build/kubefuzz-api.test is missing; run: make api")
    with tempfile.TemporaryDirectory(dir=out) as d:
        if corpus:
            shutil.copytree(corpus, Path(d) / "testdata/fuzz/FuzzAPI")
        r = sim.run([str(BINARY), "-test.run=^FuzzAPI$"], timeout=300, cwd=d, env=dict(
            os.environ, KUBEFUZZ_API_EXPORT=str(Path(d) / "objects"), KUBEFUZZ_API_OUT=d,
            KUBEFUZZ_API_SEEDS=str(ROOT / "overlay/pkg/kubefuzzapi/testdata/seeds.yaml")))
        if not (Path(d) / "objects").exists():
            raise sim.InfraError("the harness exported nothing: " + (r.stdout + r.stderr)[-500:])
        return [json.loads(l) for l in open(Path(d) / "objects")]


def marked(objects):
    return any(MARKER in o["metadata"]["name"] for o in objects)


def check(cluster, objects, out, crash_is):
    """One batch with a marker object that makes a component crash."""
    marker = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": MARKER}}
    batch = objects[:11] + [marker] + objects[11:19]
    stats, found = hunt(cluster, [batch, objects[19:39]], out, time.time() + 900)
    return [("one finding, and the batch without the marker has none", len(found) == 1 and stats["batches"] == 2),
            ("the crash is attributed to the marker object", bool(found) and found[0]["objects"] == [marker]),
            ("it is confirmed alone, in the right component",
             bool(found) and found[0]["verdict"] == "CONFIRMED" and any(crash_is in e for e in found[0]["again"])),
            ("most objects were created", stats["created"] > stats["rejected"])]


def logic_test(out):
    class Fake:
        def __init__(self, crashes):
            self.crashes, self.runs = crashes, 0

        def run(self, objects):
            self.runs += 1
            hit = self.crashes(objects, self.runs)
            return {"created": len(objects), "rejected": 0, "events": ["fake crashed"] if hit else []}

    objects = export(None, out)
    kinds = {(o["apiVersion"], o["kind"]) for o in objects}
    ready, _ = select(objects, kinds)
    checks = check(Fake(lambda objs, _: marked(objs)), ready, out / "one", "fake")

    ids = [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": str(i)}} for i in range(32)]
    both = lambda objs, _: {"3", "20"} <= {o["metadata"]["name"] for o in objs}
    _, found = hunt(Fake(both), [ids], out / "two", time.time() + 60)
    checks += [("a crash that needs two objects is kept as a group", [f["verdict"] for f in found] == ["GROUP"])]
    _, found = hunt(Fake(lambda _, run: run == 1), [ids], out / "flaky", time.time() + 60)
    checks += [("a crash that does not come back is not confirmed", [f["verdict"] for f in found] == ["NOT REPRODUCED"])]

    calls, real = [], sim.kubectl
    sim.kubectl = lambda *args, **_: calls.append(args)
    try:
        Cluster._delete(["configmap/a", "storageclass.storage.k8s.io/b"], {"b", "standard"}, "ns")
    finally:
        sim.kubectl = real
    checks += [("only what the batch created is patched and deleted",
                [c[1] for c in calls if c[0] == "patch"] == ["storageclass.storage.k8s.io/b"]
                and calls[1][-2:] == ("configmap/a", "storageclass.storage.k8s.io/b")
                and not any("standard" in x for c in calls for x in c))]

    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [{"name": "c", "image": "x"}]}}
    host = json.loads(json.dumps(pod))
    host["spec"]["containers"][0]["securityContext"] = {"privileged": True}
    hook = {"apiVersion": "a/v1", "kind": "ValidatingWebhookConfiguration", "metadata": {"name": "w"}}
    odd = {"apiVersion": "a/v1", "kind": "Odd", "metadata": {"name": "o"}}
    kept, skipped = select([pod, pod, host, hook, odd], {("v1", "Pod")})
    two = prepare([kept[0], kept[0]], "ns", {("v1", "Pod"): True})
    checks += [("webhooks, privileged pods, unknown types and copies are left out", len(kept) == 1 and sum(skipped.values()) == 3),
               ("a fuzzed image is never pulled", kept[0]["spec"]["containers"][0]["image"] == sim.REPLAY_IMAGE),
               ("objects with the same name can share a batch", two[0]["metadata"]["name"] != two[1]["metadata"]["name"]),
               ("every object is in exactly one batch", sorted(json.dumps(o) for b in batches(ready, 40) for o in b)
                == sorted(json.dumps(o) for o in ready))]
    return checks


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", type=Path, help="default: the newest private-findings/api-*/corpus/FuzzAPI")
    ap.add_argument("--time", type=int, default=600, help="start no batch after this many seconds")
    ap.add_argument("--batch", type=int, default=40)
    ap.add_argument("--settle", type=int, default=8, help="seconds between creating and deleting")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--logic-test", action="store_true")
    a = ap.parse_args()
    private = engine.private_dir()
    if a.self_test or a.logic_test:
        with tempfile.TemporaryDirectory(dir=private, prefix="selftest-") as d:
            if a.logic_test:
                checks = logic_test(Path(d))
            else:
                cluster = Cluster(a.settle, lambda objs: sim.abort_components(None, None) if marked(objs) else None)
                objects, _ = select(export(None, Path(d)), cluster.namespaced)
                checks = check(cluster, [o for b in batches(objects, 40) for o in b], Path(d) / "one", "kube-scheduler")
        for name, ok in checks:
            print(f"{'PASS' if ok else 'FAIL'}  {name}")
        return 0 if all(ok for _, ok in checks) else 1

    corpus = a.corpus or max(private.glob("api-*/corpus/FuzzAPI"), default=None)
    cluster = Cluster(a.settle)
    out = private / time.strftime("cluster-%Y%m%d-%H%M%S")
    out.mkdir(mode=0o700)
    exported = export(corpus, out)
    objects, skipped = select(exported, cluster.namespaced)
    todo = batches(objects, a.batch)
    print(f"{len(objects)} objects of {len({o['kind'] for o in objects})} kinds in {len(todo)} batches")
    stats, findings = hunt(cluster, todo, out, time.time() + a.time)
    lines = [f"{k}: {v}" for k, v in stats.items()]
    lines += [f"findings: {len(findings)} ({', '.join(f['verdict'] for f in findings) or 'none'})", "", "Left out:", ""]
    lines += [f"* {n} x {why}" for why, n in skipped.most_common()]
    print("\n".join(lines))
    engine.write_summary(out.name, ["Valid objects from the API fuzzer on a real cluster.", "", *lines, ""])
    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except sim.InfraError as e:
        print("cluster_fuzz:", e, file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        sys.exit(130)
