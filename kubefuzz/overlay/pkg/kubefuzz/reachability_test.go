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

package kubefuzz

import (
	"context"
	"os"
	"testing"

	v1 "k8s.io/api/core/v1"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/kubernetes/pkg/api/legacyscheme"
	"k8s.io/kubernetes/pkg/apis/core"
	podstore "k8s.io/kubernetes/pkg/registry/core/pod"
)

// TestStaleInitStatusIsWritableViaPodsStatus checks that the input behind
// findings-confirmed/status-update-aborted survives the real apiserver
// pods/status write path (status strategy PrepareForUpdate + ValidateUpdate).
// If this fails, that finding is not reachable and must be withdrawn.
func TestStaleInitStatusIsWritableViaPodsStatus(t *testing.T) {
	data, err := os.ReadFile("testdata/nginx-pod.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ins, err := InputsFromYAML("nginx-pod.yaml", data)
	if err != nil || len(ins) == 0 || ins[0].Pod == nil {
		t.Fatalf("no API pod: %v", err)
	}
	old := ins[0].Pod.DeepCopy()
	old.Spec.RestartPolicy = v1.RestartPolicyNever
	upd := old.DeepCopy()
	upd.ResourceVersion = "2"
	upd.Status.InitContainerStatuses = []v1.ContainerStatus{{Name: "ghost"}}

	toInternal := func(p *v1.Pod) *core.Pod {
		out := &core.Pod{}
		if err := legacyscheme.Scheme.Convert(p, out, nil); err != nil {
			t.Fatal(err)
		}
		return out
	}
	oldI, newI := toInternal(old), toInternal(upd)
	ctx := genericapirequest.WithNamespace(context.Background(), old.Namespace)
	podstore.StatusStrategy.PrepareForUpdate(ctx, newI, oldI)
	if errs := podstore.StatusStrategy.ValidateUpdate(ctx, newI, oldI); len(errs) > 0 {
		t.Fatalf("apiserver rejects the stale init status (finding NOT reachable): %v", errs)
	}
	if len(newI.Status.InitContainerStatuses) != 1 || newI.Status.InitContainerStatuses[0].Name != "ghost" {
		t.Fatalf("PrepareForUpdate dropped the entry (finding NOT reachable): %+v", newI.Status.InitContainerStatuses)
	}
	t.Logf("apiserver accepts pods/status update with initContainerStatuses=[ghost] and no init containers in spec")
}
