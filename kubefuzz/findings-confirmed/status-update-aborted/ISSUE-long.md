<!-- Title: -->
kubelet drops all status updates for a pod whose status lists an init container that is not in the spec

<!-- Labels to add in the body or after filing: /sig node  /kind bug -->

### What happened?

If a pod's `status.initContainerStatuses` contains an entry that matches no
init container in the spec, and the kubelet has no cached status for the pod,
the kubelet rejects every status update for that pod:

```
status_manager.go:953] "Status update on pod aborted" err="found mismatch between pod spec and status, container: ghost" pod="default/ghost-demo"
```

The pod's status in the API is never updated again. A `restartPolicy: Never`
pod whose container exits stays `Running` and `Ready` forever, so for example a
Job never sees it finish. Deleting the pod also hangs in `Terminating` until
it is force-deleted (reproduced on kind, see below).

Conditions (all three are needed):

1. `spec.restartPolicy` is `Never` or `OnFailure`. With `Always`,
   `checkContainerStateTransition` returns early.
2. `status.initContainerStatuses` has an entry that cannot be matched to
   `spec.initContainers`. The apiserver accepts this on a `pods/status` write:
   `ValidatePodStatusUpdate` deliberately does not check it
   (`pkg/apis/core/validation/validation.go`, comment *"consumers of those
   fields must account for unexpected data"*).
3. The kubelet has no cached status for the pod, i.e. a newly bound pod before
   its first sync, or any pod after a kubelet restart. In that case
   `updateStatusInternal` uses `pod.Status` from the API as the old status.

Code path (v1.37.2):

- `pkg/kubelet/status/status_manager.go`, `checkContainerStateTransition`:
  for old init container statuses it calls
  `kubeutil.GetContainerByIndex(podSpec.InitContainers, oldStatuses.InitContainerStatuses, i)`.
  If that fails, it returns `found mismatch between pod spec and status`.
- `updateStatusInternal` logs "Status update on pod aborted" and returns
  without caching the new status. The next update therefore compares against
  the same stale `pod.Status` and is dropped again, so the condition never
  clears by itself.

The loop over `oldStatuses.ContainerStatuses` just above already tolerates
unknown names (it only matches by name). The init container loop does not.

### What did you expect to happen?

The kubelet should ignore (or overwrite) old init container statuses that have
no counterpart in the spec, and keep publishing the pod's real status, the
same way it treats unknown entries in `containerStatuses`.

### How can we reproduce it (as minimally and precisely as possible)?

**Unit test** (fails on v1.37.2; drop into `pkg/kubelet/status/`):

```go
package status

import (
	"testing"

	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/klog/v2/ktesting"
)

func TestStaleInitContainerStatusBlocksStatusUpdates(t *testing.T) {
	logger, _ := ktesting.NewTestContext(t)
	m := newTestManager(&fake.Clientset{})
	pod := getTestPod()
	pod.Spec.RestartPolicy = v1.RestartPolicyNever
	pod.Spec.Containers = []v1.Container{{Name: "app", Image: "busybox"}}
	pod.Spec.InitContainers = nil
	// Accepted by the apiserver on a pods/status write.
	pod.Status.InitContainerStatuses = []v1.ContainerStatus{{Name: "ghost"}}

	m.SetPodStatus(logger, pod, v1.PodStatus{
		Phase: v1.PodRunning,
		ContainerStatuses: []v1.ContainerStatus{{
			Name:  "app",
			State: v1.ContainerState{Running: &v1.ContainerStateRunning{}},
		}},
	})

	if _, ok := m.GetPodStatus(pod.UID); !ok {
		t.Errorf("status update dropped: previous status lists an init container that is not in the spec")
	}
}
```

```
--- FAIL: TestStaleInitContainerStatusBlocksStatusUpdates
    status_manager.go:953: "Status update on pod aborted" err="found mismatch between pod spec and status, container: ghost" pod="new/foo"
```

I also checked that the apiserver accepts the triggering write: running
`podstore.StatusStrategy.PrepareForUpdate` + `ValidateUpdate`
(`pkg/registry/core/pod`) on the pod with
`initContainerStatuses: [{name: ghost}]` and no init containers in the spec
returns no errors, and the entry is kept.

**On a cluster (kind, v1.37.0 node image), reproduced:**

Two identical pods. Only `ghost-demo` gets the extra status entry, and
`control-demo` is the control.

```sh
kind create cluster --name ghost
for n in ghost-demo control-demo; do
kubectl apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $n
spec:
  restartPolicy: Never
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh", "-c", "sleep 90"]
EOF
done
kubectl wait --for=condition=Ready pod/ghost-demo pod/control-demo

# Stop the kubelet so that on start it has no cached status for the pod,
# then add an init container status for a container that is not in the spec
# (any client with pods/status write access can do this).
docker exec ghost-control-plane systemctl stop kubelet
kubectl patch pod ghost-demo --subresource=status --type=merge -p \
  '{"status":{"initContainerStatuses":[{"name":"ghost","image":"busybox:1.36","imageID":"","ready":false,"restartCount":0,"state":{"waiting":{"reason":"PodInitializing"}}}]}}'
docker exec ghost-control-plane systemctl start kubelet

# wait ~90s for both containers to exit
kubectl get pods
docker exec ghost-control-plane journalctl -u kubelet | grep "Status update on pod aborted"
```

Observed:

```
17:42:10 control-demo   Succeeded   ghost-demo   Running
17:42:40 control-demo   Succeeded   ghost-demo   Running

$ crictl ps -a --name app      # on the node
control-demo  CONTAINER_EXITED
ghost-demo    CONTAINER_EXITED

$ kubectl get pod ghost-demo -o jsonpath='{.status.phase} {.status.containerStatuses[0].state}'
Running {"running":{"startedAt":"2026-11-07T17:40:30Z"}}

E1107 17:40:40.463853 2249 status_manager.go:953] "Status update on pod aborted" err="found mismatch between pod spec and status, container: ghost" pod="default/ghost-demo"
E1107 17:42:00.548894 2249 status_manager.go:953] "Status update on pod aborted" err="found mismatch between pod spec and status, container: ghost" pod="default/ghost-demo"
```

The container exited, but the API still shows it running and Ready.

**Deletion also hangs.** After `kubectl delete pod ghost-demo` (default 30 s
grace period), `control-demo` was gone within 10 s, but `ghost-demo` stayed
`Terminating` for more than 2.5 minutes until I force-deleted it. Restarting
the kubelet again did not help (4 more "aborted" lines, still Terminating).
The kubelet never gets to the final API delete, because that also goes
through the status manager. The only way out was
`kubectl delete pod --force --grace-period=0`.

### Anything else we need to know?

Found with a structure-aware fuzzer (libFuzzer + libprotobuf-mutator) that
drives pods through the kubelet's admission, `SyncPod`, status and termination
paths, with a fake CRI. The fuzzer flagged it as "kubelet has no status for an
admitted pod".

Impact: this needs `pods/status` write access, which is privileged. But
whoever holds it can make a status they write stick: normally the kubelet
corrects a wrong status on its next sync, but here every kubelet update is
dropped. Status-driven controllers (Jobs, endpoints via readiness) then act
on stale or forged data, and the pod cannot be deleted gracefully. A pod
whose container has exited stays `Ready`, so it may also stay in Service
endpoints (not tested).

The original fuzzer input also reproduces on kind (v1.37.0) when a new pod
already has the bad status before the kubelet first sees it: the container runs,
the API keeps showing `Pending`, and deletion hangs. An identical pod without
that status entry runs and is deleted normally.

A possible fix is to skip unmatched entries in the init container loop of
`checkContainerStateTransition` instead of returning an error (mirroring the
`ContainerStatuses` loop). Alternatively, the kubelet could drop unknown
entries when it builds the status, so the bad entry is not carried forward.

Related but different cause: #143653 and #143654 log the same "Status update on
pod aborted" message after a container is re-run.

AI disclosure: an AI assistant (Claude) helped with the reproduction tooling and
this report.

### Kubernetes version

<details>

Unit test: `v1.37.2` source tree. Cluster: kind v0.33.0, node image v1.37.0.
Older versions not checked.

```console
$ kubectl version
Server Version: v1.37.0
```

</details>

### Cloud provider

<details>
n/a (unit test / kind)
</details>

### OS version

<details>
n/a
</details>

### Install tools

<details>
kind (for the cluster reproduction)
</details>

### Container runtime (CRI) and version (if applicable)

<details>
containerd v2.3.4 (kind default); not CRI-specific
</details>

### Related plugins (CNI, CSI, ...) and versions (if applicable)

<details>
n/a
</details>
