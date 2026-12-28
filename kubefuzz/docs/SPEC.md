# Spec: fuzz all of Kubernetes

Status: stage A built and tested in a 60 s run, the others not started (2026-12-27). Target: Kubernetes v1.37.2. Tasks: [TASKS.md](TASKS.md).

## Goal

Find inputs that crash, hang or wedge any Kubernetes component, starting from
objects a client can send to the API server. Every reported finding is
reproduced on a real cluster or labelled as not reproduced.

Not a goal: etcd, containerd and CoreDNS internals (separate projects with their
own fuzzers), cloud providers, kubectl, CRDs and webhooks written by others.

## Components

| Id | Component | Entry point | Method |
|---|---|---|---|
| K | kubelet | pod add/sync/update/delete | done: `kubefuzz-lpm`, `engine.py` |
| A | kube-apiserver | decode, default, validate, convert, create/update strategies of every built-in type | in-process, coverage-guided |
| R | all components | valid objects from A applied to a kind cluster in batches | real cluster, crash detector of `sim.py` |
| P | kube-proxy | Service + EndpointSlice -> rule sync, fake iptables/nftables | in-process |
| S | kube-scheduler | Pod + Nodes + volumes -> one scheduling cycle | in-process |
| C | controller-manager | one sync per controller, fake clientset | in-process, one controller at a time |

Order: A, R, P, S, C. A comes first because it filters the input of R.

## Stage A: API server, in-process

* Input: type index + edit script + second edit script. The scripts change a small
  valid object of that type (`overlay/pkg/kubefuzzapi/testdata/seeds.yaml`), so
  most inputs stay valid. Native Go fuzzing guides the scripts by coverage.
* Steps for each input: decode -> default -> convert to internal -> `rest.BeforeCreate`
  with the real registry strategy -> convert to every served version and back ->
  encode -> `rest.BeforeUpdate` against the second object, if there is one.
* Oracles:
  1. A panic, or a run over 5 s. Declarative validation recovers its own panics
     and returns an ordinary error, so that error text counts as a panic too.
  2. Round trip: a stored object reads back the same in every version.
  3. Defaulting twice gives the same object.
  4. An object accepted by create is accepted by an update that changes nothing.
* Oracles 2-4 only hold for accepted objects. Each needs an allowlist, because
  some types are lossy between versions by design.

## Stage R: real cluster

* Input: accepted objects from A that added coverage.
* Applied in batches to a throwaway kind cluster, then deleted.
* Detector: `sim.Baseline` (panics in component logs, restarts of kubelet,
  containerd and every kube-system container).
* A batch with a finding is split in half until one object, or the smallest
  group that still reproduces, is left.
* Must not count as findings: objects that legitimately break the cluster
  (webhooks that match everything, quotas, network policies, a deleted
  kube-system object). These kinds are excluded from R or limited by the
  generator, and the list of exclusions is part of the report.

## Security findings

Any object that an ordinary user may create and that crashes or hangs a control
plane component is a vulnerability until shown otherwise.

A panic in stage A is not yet that: the real API server recovers most panics of a
request and answers 500. The impact is unknown until stage R has run the object.

* New findings go to `private-findings/`, not to `runs/`. The folder is ignored
  by git and readable by the owner only.
* Default is private: every panic, hang, out-of-memory and component restart.
  A person moves a finding out after triage. The tool never does.
* `runs/*-summary.md`, which may be committed, contains numbers only. Reports, the
  ledger, corpora and logs stay in `private-findings/`.
* An unreported bug must not appear in `KnownBug`, in tests or seeds under
  `overlay/`, in `findings-confirmed/` or in commit messages. All of them are public.
* Private findings are reported through https://kubernetes.io/security (not a
  public issue or PR) and stay private until the Kubernetes security team agrees
  to publish. The tool never sends anything.
* Triage questions: which component, which verb and resource, who has that
  permission by default (user, namespace admin, node, cluster admin), does the
  component recover, does the object survive a restart (crash loop)?

## Limits

* Development machine: 8 GB RAM, about 5 GB free disk. Builds and cluster runs
  are done one after the other. Fuzzing stops below 2 GB of free disk.
* Longer campaigns need a Linux host: see T7.
* Harness v1.37.2, kind node v1.37.0.

## Done when

* A: at least 50 types have an object that create accepts, a planted panic is found by search,
  no unexplained oracle failure in a 10 minute run.
* R: a planted component crash inside a batch is attributed to the right object.
* Security: a planted panic lands in `private-findings/`, and `git add -A` does
  not stage it.
