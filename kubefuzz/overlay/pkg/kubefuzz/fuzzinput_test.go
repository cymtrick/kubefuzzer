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
	"testing"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestFuzzInputRoundTrip(t *testing.T) {
	pod := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p"}}
	node := &v1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n"}}
	pb, _ := pod.Marshal()
	nb, _ := node.Marshal()
	got, err := DecodeFuzzInput(EncodeFuzzInput(pb, nb, 5))
	if err != nil {
		t.Fatal(err)
	}
	if got.Pod.Name != "p" || got.Node == nil || got.Node.Name != "n" || got.Scenarios != 5 {
		t.Fatalf("round trip lost data: %+v", got)
	}
}

func TestKnownBugMatchesCauseNotSymptom(t *testing.T) {
	noStatus := Finding{Kind: KindInvariant, Message: "after admit+sync: kubelet has no status for pod x"}
	pod := func(policy v1.RestartPolicy, spec, status []string) *v1.Pod {
		p := &v1.Pod{Spec: v1.PodSpec{RestartPolicy: policy}}
		for _, n := range spec {
			p.Spec.InitContainers = append(p.Spec.InitContainers, v1.Container{Name: n})
		}
		for _, n := range status {
			p.Status.InitContainerStatuses = append(p.Status.InitContainerStatuses, v1.ContainerStatus{Name: n})
		}
		return p
	}
	for name, tc := range map[string]struct {
		pod   *v1.Pod
		f     Finding
		known bool
	}{
		"unknown entry":             {pod(v1.RestartPolicyNever, nil, []string{"ghost"}), noStatus, true},
		"wrong order":               {pod(v1.RestartPolicyOnFailure, []string{"a", "b"}, []string{"b", "a"}), noStatus, true},
		"same symptom, clean":       {pod(v1.RestartPolicyNever, []string{"a"}, []string{"a"}), noStatus, false},
		"same symptom, Always":      {pod(v1.RestartPolicyAlways, nil, []string{"ghost"}), noStatus, false},
		"other finding, same input": {pod(v1.RestartPolicyNever, nil, []string{"ghost"}), Finding{Kind: KindNilDeref}, false},
	} {
		if got := KnownBug(tc.pod, tc.f) != ""; got != tc.known {
			t.Errorf("%s: known=%v, want %v", name, got, tc.known)
		}
	}
}
