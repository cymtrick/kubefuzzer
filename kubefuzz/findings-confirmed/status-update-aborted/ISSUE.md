<!-- Title: -->
Pod gets stuck if its status lists an init container that isn't in the spec

<!-- Labels to add after filing: /sig node  /kind bug. Longer version: ISSUE-long.md -->

### What happened?

While fuzzing the kubelet, I found that a pod gets stuck if `status.initContainerStatuses` has an entry for an init container that isn't in its spec. I haven't seen this happen in normal use; I add the entry by hand in the steps below.

After a kubelet restart, the kubelet stops updating that pod's status completely. It logs this each time it tries:

```
status_manager.go:953] "Status update on pod aborted" err="found mismatch between pod spec and status, container: ghost" pod="default/ghost-demo"
```

The container exited, but the API still said the pod was `Running` and ready. Deleting it hung in `Terminating` until I force deleted it. Restarting the kubelet again didn't help.

It only happens when `restartPolicy` is `Never` or `OnFailure`, and the kubelet has no cached status for the pod yet (new pod, or the kubelet just restarted).

### What did you expect to happen?

The kubelet should ignore the unknown entry and keep updating the pod. It already does that for unknown names in `containerStatuses`.

### How can we reproduce it (as minimally and precisely as possible)?

```sh
kind create cluster --name ghost
kubectl apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ghost-demo
spec:
  restartPolicy: Never
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh", "-c", "sleep 90"]
EOF
kubectl wait --for=condition=Ready pod/ghost-demo

# restart the kubelet, adding the bad status entry while it's down
docker exec ghost-control-plane systemctl stop kubelet
kubectl patch pod ghost-demo --subresource=status --type=merge -p \
  '{"status":{"initContainerStatuses":[{"name":"ghost","image":"busybox:1.36","imageID":"","ready":false,"restartCount":0,"state":{"waiting":{"reason":"PodInitializing"}}}]}}'
docker exec ghost-control-plane systemctl start kubelet
```

Wait about 90 seconds for the container to exit. `kubectl get pod ghost-demo` still says `Running`, and `kubectl delete pod ghost-demo` hangs. The same pod without the patch goes to `Succeeded` and deletes fine.

### Anything else we need to know?

I think it comes from `checkContainerStateTransition` in `pkg/kubelet/status/status_manager.go`. When an old init container status has no match in the spec it returns an error, so `updateStatusInternal` drops the update without caching anything. The next update is compared with the same old status and gets dropped too.

You need write access to `pods/status` to get into this state, so I don't expect it to be common. But the API server accepts the write, and validation has a comment saying consumers of those fields have to handle unexpected data.

Skipping the unmatched entries fixes it in my unit test on v1.37.2. I can send a PR.

I found this while fuzzing the kubelet for my master's project. #143653 has the same "Status update on pod aborted" log line, but looks like a different cause.

I used an AI assistant (Claude) for some of the testing and to help write this up.

### Kubernetes version

v1.37.0 on kind. The unit test also fails on the v1.37.2 source. I haven't checked older versions.

### Cloud provider

None, local kind cluster

### OS version

macOS host, default kind node image

### Install tools

kind v0.33.0

### Container runtime (CRI) and version (if applicable)

containerd 2.3.4

### Related plugins (CNI, CSI, ...) and versions (if applicable)

None
