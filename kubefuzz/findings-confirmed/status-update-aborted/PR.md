<!-- DRAFT for kubernetes/kubernetes. Review and reword before submitting.
Kubernetes forbids AI-generated commit messages and AI co-author trailers:
write the commit message yourself, without @mentions or "fixes #N".
File ISSUE.md first and put its number below. The CLA must be signed. -->

#### What type of PR is this?

/kind bug
/sig node

#### What this PR does / why we need it:

If a pod with `restartPolicy: Never` or `OnFailure` has an entry in
`status.initContainerStatuses` that does not match the init container at the
same index in the spec, and the kubelet has no cached status for the pod, the
kubelet drops every status update for it ("Status update on pod aborted ...
found mismatch between pod spec and status"). The old status is never replaced,
so this does not clear by itself: the pod keeps its stale phase and deletion
hangs in Terminating until it is forced.

The API server deliberately accepts such statuses on `pods/status`
(`ValidatePodStatusUpdate`).

`checkContainerStateTransition` now looks up init containers by name and ignores
statuses without a counterpart in the spec, as the loop over regular containers
already does. Illegal transitions of known init containers are still rejected.

#### Which issue(s) this PR is related to:

Fixes #145407

#### Special notes for your reviewer:

Writing the status requires `pods/status` access. Reproduced on kind with a
v1.37.0 node. The added test fails without the fix.

#### Does this PR introduce a user-facing change?

```release-note
Fixed a kubelet bug where a pod's status was never updated again, and its deletion hung, if its status listed an init container that is not in the pod spec.
```

#### AI usage disclosure:

YES. The bug was found with a fuzzer. The fix, the test and a draft of this
description were written with an AI assistant.
