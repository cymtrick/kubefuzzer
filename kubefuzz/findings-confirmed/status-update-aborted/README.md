# Kubelet drops all status updates when the previous status lists an unknown init container

**Reported:** https://github.com/kubernetes/kubernetes/issues/145407 (2026-12-27).
**Found by:** `kubefuzz-lpm`, about 1.2k executions (invariant oracle: "kubelet has
no status for pod after admit+sync").
**Version:** Kubernetes v1.37.2.
**Severity:** low–medium (a liveness/robustness problem for one pod; no crash).
**Status:** reproduced in a minimal upstream-style unit test and on a kind cluster (v1.37.0, see `kind-repro.log`): the pod stays Running after its container exits, and deletion hangs in Terminating. A quick search
found no existing report, but search the issue tracker before filing.

## What happens

Conditions:
* `spec.restartPolicy` is `Never` or `OnFailure`, and
* `status.initContainerStatuses` contains an entry that matches no init
  container in the spec (e.g. `{name: ghost}`), and
* the kubelet has no cached status for the pod yet (a newly bound pod, or any
  pod after a kubelet restart).

Under these conditions `checkContainerStateTransition`
(`pkg/kubelet/status/status_manager.go:892-896`) returns `found mismatch
between pod spec and status`. `updateStatusInternal` (`:952-955`) then logs
"Status update on pod aborted" and drops the update. Nothing is cached, so the
next update hits the same stale `pod.Status` and is dropped again. The
containers run, but the pod's status in the API stays at whatever the other
client wrote. For example, a Job with `restartPolicy: Never` never sees its pod
finish.

## Why this input is reachable

The apiserver deliberately does not reject it
(`pkg/apis/core/validation/validation.go:6201-6203`):

> there is no check that ContainerStatuses, InitContainerStatuses, and
> EphemeralContainerStatuses doesn't have duplicate conatainer names or
> statuses of containers that are not defined in the pod spec … consumers of
> those fields must account for unexpected data.

Any client with `pods/status` write access (a controller, an operator, or a
compromised component) can therefore plant the entry. This is **tested**, not
only read from the comment: `TestStaleInitStatusIsWritableViaPodsStatus`
(`overlay/pkg/kubefuzz/reachability_test.go`) runs the real
`podstore.StatusStrategy.PrepareForUpdate` + `ValidateUpdate` and both accept it.

## Reproduce

```sh
# minimal unit test, no fuzzer involved (fails = bug present)
cd third_party/kubernetes
KUBEFUZZ_REPRO=1 go test ./pkg/kubelet/status/ -run TestKubeFuzzStaleInitContainerStatusBlocksStatusUpdates -v
# the stale status passes the real apiserver pods/status strategy
go test ./pkg/kubefuzz/ -run TestStaleInitStatusIsWritableViaPodsStatus -v

# original fuzzer input through the full kubelet harness
build/kubefuzz repro findings-confirmed/status-update-aborted/fuzzer-input.bin
```

The exact fuzzer input also reproduces on a real kind cluster (v1.37.0), see
`sim-replay.log`: `make sim-replay` (needs Docker and kind). A control pod without
the saved status runs normally next to it.

Files: `fuzzer-input.bin` (libFuzzer input), `pod-as-kubelet-received.yaml`,
`report.json`, test in `overlay/pkg/kubelet/status/kubefuzz_repro_test.go`.

## Possible fix

When matching the previous status in `checkContainerStateTransition`, skip
init container statuses that have no spec counterpart instead of failing. The
container-status loop above it already tolerates unknown names.
