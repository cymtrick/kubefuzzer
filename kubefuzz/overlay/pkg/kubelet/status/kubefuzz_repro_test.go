/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package status

import (
	"os"
	"testing"

	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/klog/v2/ktesting"
)

// Found by kubefuzz (findings-confirmed/status-update-aborted).
//
// The apiserver deliberately accepts container statuses for containers that
// are not in the spec (validation.go: "consumers of those fields must account
// for unexpected data"). If such a stale init container status is present
// when the kubelet has no cached status for the pod (new pod or kubelet
// restart) and restartPolicy != Always, checkContainerStateTransition fails
// with "found mismatch between pod spec and status" and every status update
// for the pod is dropped: the pod runs, but its status is never published.
//
// It fails while the bug exists, so it only runs when asked:
//
//	KUBEFUZZ_REPRO=1 go test ./pkg/kubelet/status/ -run TestKubeFuzzStale -v
func TestKubeFuzzStaleInitContainerStatusBlocksStatusUpdates(t *testing.T) {
	if os.Getenv("KUBEFUZZ_REPRO") != "1" {
		t.Skip("reproducer for a known kubelet bug; set KUBEFUZZ_REPRO=1 to run")
	}
	logger, _ := ktesting.NewTestContext(t)
	m := newTestManager(&fake.Clientset{})
	pod := getTestPod()
	pod.Spec.RestartPolicy = v1.RestartPolicyNever
	pod.Spec.Containers = []v1.Container{{Name: "app", Image: "busybox"}}
	pod.Spec.InitContainers = nil
	// Written by some other client through pods/status; the apiserver allows it.
	pod.Status.InitContainerStatuses = []v1.ContainerStatus{{Name: "ghost"}}

	newStatus := v1.PodStatus{
		Phase: v1.PodRunning,
		ContainerStatuses: []v1.ContainerStatus{{
			Name:  "app",
			State: v1.ContainerState{Running: &v1.ContainerStateRunning{}},
		}},
	}
	m.SetPodStatus(logger, pod, newStatus)

	if _, ok := m.GetPodStatus(pod.UID); !ok {
		t.Errorf("BUG: kubelet dropped the status update for pod %s because the previous status "+
			"has an init container status not in the spec; the pod will never report Running", pod.Name)
	}
}
