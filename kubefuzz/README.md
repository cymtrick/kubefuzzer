# KubeFuzz v2: real-kubelet fuzzing and live manifest checking

Rewrite of the 2024 thesis harness (`../src`, `~/kubefuzzthesis`) against
**Kubernetes v1.37.2**. Two tools share one harness:

| Tool | What it does |
|---|---|
| `kubefuzz check / watch` | Runs your YAML manifests through the real kubelet code and reports crashes (nil dereferences, index errors, panics in kubelet goroutines), hangs and invariant violations. `watch` re-checks every time you save a file. |
| `kubefuzz-lpm` | Structure-aware fuzzer: libFuzzer + libprotobuf-mutator generate `core/v1` Pods, guided by **Go coverage of the kubelet** (`-d=libfuzzer`). |
| `go test -fuzz FuzzKubeletPod` | Native Go fuzzing baseline with the same harness and oracle (byte-level mutation of the protobuf pod). |

## Quick start

```sh
make setup            # sparse clones: Kubernetes v1.37.2, libFuzzer sources, LPM v1.1
make cli              # -> build/kubefuzz
build/kubefuzz check examples/web-app.yaml -v
build/kubefuzz watch ./my-manifests          # edit + save a file, see the verdict
make lpm seeds        # -> build/kubefuzz-lpm, corpus/seeds
make fuzz-lpm FUZZ_TIME=3600                 # results in runs/lpm-*/ (uses cpp/kubelet.dict)
build/kubefuzz repro runs/lpm-*/artifacts/crash-*   # replay a crash, print the pod
make fuzz-go FUZZ_TIME=600                   # native baseline
make test
```

Requirements: Go ≥ 1.26, Apple clang or clang, `protobuf@21` (3.21.x,
`brew install protobuf@21`; override with `PROTOBUF=`). No full LLVM is
needed: libFuzzer is built from `compiler-rt/lib/fuzzer` sources.
**Disk/RAM:** about 3–4 GB of Go build cache (normal + instrumented builds).
Coverage instrumentation is scoped to the kubelet, pod validation and the
harness. `-gcflags=all=` doubled the cache and pushed an 8 GB Mac into 12 GB
of swap. On an 8 GB machine keep `-p 2`
(the Makefile default); the kubelet link step is memory hungry.

## Simulation on a real cluster

`check` uses real kubelet code with a fake runtime. `scripts/sim.py` applies the
same manifests to a throwaway [kind](https://kind.sigs.k8s.io) cluster with the
real kubelet, containerd and control plane, then deletes them again:

```sh
make sim FILES="my-app.yaml manifests/"   # needs Docker and kind
make sim-replay INPUT=runs/.../crash-...  # replays a fuzzer input, see below
make sim-test                             # proves the detectors work
make sim-down                             # deletes the cluster (kept between runs)
```

| Verdict | Meaning |
|---|---|
| CRASH | a component panicked; the component logs are saved in `runs/sim-*/` |
| SUSPECT | a component restarted without a panic trace (OOM, lost lease): re-run before claiming a bug |
| STUCK | a pod outlives its own grace period by 25 s, or the API status contradicts containerd for 12 s |
| REJECTED | the apiserver refused at least one object |
| NOT REACHED | not every pod started a main container (image pull, scheduling, bad command...) or a CRD is missing, so the config was not fully tested |
| OK | every pod started a container and every component survived; an app that crash-loops by itself is listed as a note |

* kubectl runs inside the node, so your kubeconfig and other clusters are not touched.
* Private images must be loaded first: `kind load docker-image IMAGE --name kubefuzz-sim`.
* Objects in `default` are moved to a private namespace per manifest.
* Manifests run 3 at a time. Findings are re-run alone; one that does not
  come back is still reported as NOT REPRODUCED, with its evidence, and fails the run.
* The cluster runs kind's default node image (v1.37.0 with kind v0.33.0), the
  in-process harness v1.37.2. Use `--image kindest/node:...` for other versions.
* The `kfcanary` examples do not crash a stock kubelet.
* It needs about 5 GB of free disk: 1 GB for the node, and Docker pushed an 8 GB
  Mac into 3 GB of extra swap.

**Replaying fuzzer inputs.** `--replay` takes a libFuzzer input or a saved
`pod-as-kubelet-received.yaml` and recreates what the harness did: it stops the
kubelet, creates the pod, writes the saved status through `pods/status`, and
starts the kubelet, which then sees a new pod that already has that status. A
control pod without the saved status runs next to it (not if the pod uses host
ports). Differences from the raw input: UID, resourceVersion, timestamps and
ownerReferences are dropped, the namespace and node name are replaced, and bytes
that are not UTF-8 become U+FFFD. `status.qosClass` is the one the apiserver
computes (it is immutable; the harness recomputes it too). REJECTED means that a real apiserver refuses
the pod or its status, so this route cannot reach the kubelet.

Verified on kind v1.37.0: `findings-confirmed/status-update-aborted/fuzzer-input.bin`
and the `runs/make-check` crash input both end as STUCK with "Status update on pod
aborted" in the kubelet log.

## Fuzzing the other components

`docs/SPEC.md` describes the plan to fuzz all components, `docs/TASKS.md` its
state. The first stage runs objects of 61 types through the API server's own
create and update code, in-process:

```sh
make api-test                 # unit tests, and a planted panic must be found
make api-fuzz TIME=60 JOBS=3  # one run, then exit
```

The scheduler, seven controllers (Deployment, ReplicaSet, StatefulSet, DaemonSet,
Job, CronJob, EndpointSlice) and kube-proxy (iptables, nftables) have a fuzzer too.
It edits small sets of objects, passes them through the same API server code, and
gives them to the real component, which runs on a fake client:

```sh
make world-test                 # unit tests, and two planted panics must be found
make world-fuzz TIME=60 JOBS=3
```

`make security-fuzz` looks for security bugs that are not crashes: pods that the
`baseline` or `restricted` Pod Security level should refuse, but allows. Each pod
passes the API server's validation and the real admission code, on create, update,
ephemeral containers and resize. A separate judge then checks the settings that the
kubelet would really give each container. `make security-test` turns off every
check of the policy in turn, and the fuzzer must notice.

`make cluster-fuzz` gives the valid objects to a real kind cluster, in batches,
and splits a batch that crashes a component down to the object. Its logic is
tested without a cluster. **It has not run on a real cluster yet.**

**Findings are private.** Both engines write to `private-findings/`, which git
ignores, because a finding may be a vulnerability. Only numbers go to
`runs/*-summary.md`. Report vulnerabilities through https://kubernetes.io/security.

## Verification engine: unattended fuzzing

The fuzzer is fast but surrounds the kubelet with fakes. The simulation is real
but takes about a minute per input. `scripts/engine.py` puts them in a funnel:

```sh
make engine TIME=3600 JOBS=2            # fuzz, triage, verify on kind, report
make engine TIME=3600 STATUS=status     # also fuzz the pod status
make engine-test                        # proves true and false findings are told apart
scripts/engine.py verify private-findings/campaign-…   # only verify an existing campaign
scripts/engine.py run --no-cluster         # no Docker: fuzz and triage only
scripts/engine.py ledger                   # everything verified so far
```

1. **Fuzz.** Findings no longer end the run. Invariant violations are saved (3
   inputs per signature) and fuzzing continues; a panic restarts the worker.
2. **Triage.** One entry per signature, and it must reproduce twice in-process.
   Known bugs are matched by their cause (`KnownBug` in
   `overlay/pkg/kubefuzz/fuzzinput.go`), so another bug with the same symptom
   still counts as new. Add an entry there when a bug is reported upstream.
3. **Verify.** The input is replayed on kind and the *same* symptom must appear,
   twice. A control pod without the fuzzed status shows whether the spec alone
   is enough.
4. **Report.** `private-findings/campaign-*/REPORT.md`, and `ledger.json` there so that a
   finding is verified once per version.

| Verdict | Meaning |
|---|---|
| CONFIRMED | same symptom on a real cluster, twice |
| OTHER SYMPTOM | the cluster misbehaved differently: check by hand |
| KNOWN | same symptom, already reported upstream |
| NOT REPRODUCED | the real cluster coped: probably a harness artefact |
| UNREACHABLE | a real apiserver refuses the pod |
| FLAKY / INCONCLUSIVE | does not repeat / the replay could not test it (the report says why) |

`STATUS=spec` (default) resets the fuzzed status, so findings are reachable with
a plain pod create. `STATUS=status` needs `pods/status` write access.

Limits: replays use busybox for every image and the cluster's own Node object;
findings that need the fuzzed Node are INCONCLUSIVE. The harness is v1.37.2 and
kind's default node v1.37.0. Fuzzing scales with `JOBS`; replays are serial
because each one stops the kubelet. The Makefile links macOS frameworks, so a
Linux server needs a small port first.

`make fuzz-lpm` uses the same fuzzer binary, so it now also runs in spec mode and
does not stop on invariants. To repeat the original discovery of #145407, set
`KUBEFUZZ_STATUS=status KUBEFUZZ_ABORT_ON_INVARIANT=1`.

"No findings" is weak evidence: bugs that need a value outside the dictionary
are still out of reach (see "Solved" below).

First campaign (2 workers, 8 GB Mac): 240 s in spec mode, 74,928 pods, 16,289
reached the kubelet, no findings; 90 s in status mode, 32,688 pods, only the
known #145407.

## What a check does

```
manifest ──► decode (YAML, multi-doc; Pod/Deployment/StatefulSet/DaemonSet/
             Job/CronJob/ReplicaSet/RC; ConfigMap/Secret/SA in the same file)
   ├─ kubectl-apply path: apiserver defaulting ─► ValidatePodCreate ─► UID,
   │                      nodeName, QoS, status reset (what the apiserver and
   │                      scheduler do) ─► kubelet
   └─ static-pod path (bare Pods): the kubelet's own manifest decoder
                          (tryDecodeSinglePod + applyDefaults) ─► kubelet
kubelet (real code, one fresh Kubelet per input):
   admit+sync  HandlePodAdditions → admission handlers → SyncPod
               → kuberuntime: computePodActions, sandbox config (DNS, ports,
                 security), container config (env expansion, ConfigMap/
                 Secret/downward API, mounts, subPath, devices)
   resync      SyncPod again; init containers exit 0 so app containers start
   status      generateAPIPodStatus against live CRI state
   update      HandlePodUpdates with changed image/labels (container restart)
   delete      deletion → SyncTerminatingPod (preStop, KillPod) → SyncTerminatedPod
   cleanup     HandlePodCleanups
```

Only the edges are fake: the CRI (in-memory `FakeRuntimeService`), the
apiserver client (`fake.Clientset`, preloaded with referenced
ConfigMaps/Secrets), cadvisor, volume attach/mount (every declared volume is
reported mounted), and probes.

Each manifest runs in a **child process with a timeout**. A panic in a
goroutine the kubelet spawned cannot be recovered and would kill a real
kubelet, so the parent reports it as a crash (marked "in a kubelet goroutine").
It does not get lost. Every unique crash (kind + top 3 kubelet frames) is saved
under `findings/<kind>-<signature>/` as `pod-as-kubelet-received.yaml`,
`stack.txt` and `report.json`.

Outcomes:

* **REJECTED**: the apiserver or kubelet decoder refuses the manifest (with
  the reasons). The kubelet never sees it, so no crash claim is possible.
* **CRASH**: a panic in kubelet code, classified as nil-pointer-dereference,
  nil-map-write, index-out-of-range, … with the step and top frame.
* **INVARIANT**: a published status that cannot be right (unknown phase,
  status for a container not in the spec, duplicates, several states at once).
  Only checked for API-valid pods.
* **OK**: lists phase and running containers per step with `-v`, so you can
  see how deep the pod got.

## Verified on this Mac (darwin/arm64, Go 1.26.3)

* `examples/nginx-pod.yaml`: Pending → Running → Succeeded on both paths.
* `examples/web-app.yaml` (Deployment + ConfigMap + Secret; init container,
  env/envFrom, downward API, `subPathExpr`, probes, preStop): init container
  completes, app container starts, Running → Succeeded, no findings.
* `examples/invalid-pod.yaml`: rejected on both paths with the apiserver's
  messages.
* Canaries (`--canary` / `KUBEFUZZ_CANARY=1`, containers named `kfcanary*`):
  a nil dereference on the calling goroutine and a nil-map write in a
  background goroutine (process dies). Both are reported as CRASH with saved
  reproducers, by `check` and by `watch` on an atomic-rename save.
* Native Go fuzzer: ~79k execs / 2 min, 2 workers, no findings.
* LPM spike: libFuzzer loads Go `-d=libfuzzer` counters from a c-archive on
  darwin/arm64, finds a 6-byte magic guarded in Go, and saves the crash input
  via `GOTRACEBACK=crash` + abort.
* LPM fuzzer (`build/kubefuzz-lpm`, 1 job, 4 seeds):

  | run | execs | exec/s | edges (cov) | corpus | decoded | API-valid → kubelet |
  |---|---|---|---|---|---|---|
  | 3 min (`runs/lpm-first-3min`) | 19.3k | 109 | 6,048 | 928 | 100% | 19% |
  | 7 min (`runs/lpm-canary-7min`) | 68.6k | 162 | 6,323 | 1,405 | 100% | 21% |

  The 2024 harness decoded about 4% of inputs (Quantity regex errors) and had
  no Go coverage at all.
* **Real finding**: a stale init container status makes the kubelet drop every
  status update for the pod. See `findings-confirmed/status-update-aborted/`
  (minimal unit test included).
* A timeout (postStart `sleep: 22`) turned out to be expected kubelet behaviour
  that the synchronous harness amplifies. Fuzz inputs now clamp lifecycle
  sleeps to 1 s. `check`/`watch` keep the real value.

## Solved: LPM did not find the planted canary by search

The first LPM fuzzer never found the planted canary (~250k execs, dictionary
with `kfcanary`). Measured causes, on the seeds and on corpus inputs:

1. **Existing values hardly change.** LPM picks one of all possible edits, and a
   pod has 340-1161 of them. Most set an unset field or delete or copy a set one.
   A container name changed in 0.2-0.9% of mutations; hitting one given
   dictionary word is then at best about 1 in 250,000.
2. **The repair step left 1 in 8 messages broken on purpose**, although the
   default mode discards invalid pods. New fields were not repaired either.
3. **Disk waits.** The kubelet syncs checkpoint files to disk for every pod.

Fixes: `cpp/value_mutator.h` makes half of the mutations and only changes values
that are set (dictionary words, boundary numbers, values from elsewhere in the
pod); `cpp/repair.h` repairs what validation is strict about; `engine.py` puts
the kubelet's temporary files on a RAM disk.

| | before | after |
|---|---|---|
| canary found, 100-110 s runs, dictionary contains the word | 0 of 4 runs | 4 of 7 runs, fastest 14 s |
| API-valid pods | 14-21% | 96-99% |
| kubelet runs per second, 1 worker | ~60 | ~130 |

Not solved: a magic value that is not in `cpp/kubelet.dict` is still out of
reach. Total edge coverage in short runs is about the same, partly because it
also counts validation code that only invalid pods reach. `KUBEFUZZ_VALUE_SHARE`
(percent, default 50) sets the share of the new mutator, 0 turns it off.

## Things that cost a lot of time (and are thesis material)

1. **Go coverage needs both `-tags=libfuzzer` and `-gcflags=…=-d=libfuzzer`.**
   Without the tag the link fails (`undefined builtin
   runtime.libfuzzerTraceConstCmp8`). Without the gcflag, libFuzzer is blind to
   Go code, which was the 2024 harness's state.
2. **`-handle_segv=0`**: libFuzzer must not take SIGSEGV from the Go runtime,
   or Go nil dereferences never become panics.
3. **Fakes cause false positives.** The first run "found" a nil dereference in
   `defaultNodeStatusFuncs`. It was a harness wiring bug (nil `imageManager`).
   Harness setup panics are now reported as `harness-error`, never as findings.
4. **Fakes can make the harness shallow without anyone noticing.** The stock
   fake volume manager reports nothing mounted, so every pod with a volumeMount
   stopped in `makeMounts`. Bare `GetPodStatus` calls never saw the sandbox, so
   every sync recreated it. `-v` shows phase and running containers per step,
   so this kind of silent shallowness is visible.

## Limitations (be explicit about these in the thesis)

* The CRI, volumes and probes are fakes. Bugs in CRI implementations, real
  mount code or probe execution are out of scope.
* Apiserver admission plugins (ServiceAccount token injection, LimitRanger,
  PodSecurity) are not simulated. Defaulting and validation are.
* Feature gates are at their v1.37 defaults.
* The kill path uses a 1 s grace override, so preStop `sleep` hooks don't
  turn every input into a timeout.
* Workload-level validation (e.g. Deployment selector vs labels) is not run.
  Only the generated pod is validated.

## Layout

```
overlay/                     files added to the pristine Kubernetes tree
  pkg/kubelet/kubefuzz_harness.go       Kubelet wiring + scenarios + invariants
  pkg/kubelet/config/kubefuzz_export.go static-pod decoder export
  pkg/kubefuzz/                         pipelines, runner, crash classification,
                                        native fuzz target, example tests
  cmd/kubefuzz/                         CLI: check, watch, repro, seed
  cmd/kubefuzz-bridge/                  cgo c-archive for the LPM fuzzer
cpp/kubefuzz.proto           FuzzInput {Pod, Node, scenarios}
cpp/kubefuzz_lpm.cc          LPM target + post-processors (validity repair)
cpp/repair.h                 repairs fields that API validation is strict about
cpp/value_mutator.h          mutator that changes values that are already set
scripts/                     setup.sh, run-lpm.sh, sim.py (real cluster), engine.py (fuzz + verify)
examples/                    manifests (symlink to overlay/pkg/kubefuzz/testdata)
```
