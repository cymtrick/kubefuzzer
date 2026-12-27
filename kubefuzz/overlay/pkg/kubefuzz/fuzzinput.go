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
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// FuzzInput is the decoded form of a fuzzer input file (cpp/kubefuzz.proto):
// 1 = Pod, 2 = Node, 3 = scenario mask (0 = all).
type FuzzInput struct {
	Pod       *v1.Pod
	Node      *v1.Node
	Scenarios uint32
}

// DecodeFuzzInput parses a fuzzer input file.
func DecodeFuzzInput(data []byte) (*FuzzInput, error) {
	out := &FuzzInput{}
	for len(data) > 0 {
		num, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return nil, errors.New("not a FuzzInput protobuf (bad tag)")
		}
		data = data[n:]
		m := protowire.ConsumeFieldValue(num, typ, data)
		if m < 0 {
			return nil, errors.New("not a FuzzInput protobuf (bad field)")
		}
		switch {
		case num == 1 && typ == protowire.BytesType:
			b, _ := protowire.ConsumeBytes(data)
			out.Pod = &v1.Pod{}
			if err := out.Pod.Unmarshal(b); err != nil {
				return nil, fmt.Errorf("pod bytes do not decode: %w", err)
			}
		case num == 2 && typ == protowire.BytesType:
			// Same rule as the fuzzer: an undecodable or empty node is ignored.
			b, _ := protowire.ConsumeBytes(data)
			node := &v1.Node{}
			if len(b) > 0 && node.Unmarshal(b) == nil {
				out.Node = node
			}
		case num == 3 && typ == protowire.VarintType:
			v, _ := protowire.ConsumeVarint(data)
			out.Scenarios = uint32(v)
		}
		data = data[m:]
	}
	if out.Pod == nil {
		return nil, errors.New("FuzzInput has no pod")
	}
	return out, nil
}

// EncodeFuzzInput is the inverse of DecodeFuzzInput, on raw message bytes.
func EncodeFuzzInput(pod, node []byte, scenarios uint32) []byte {
	buf := protowire.AppendTag(nil, 1, protowire.BytesType)
	buf = protowire.AppendBytes(buf, pod)
	if len(node) > 0 {
		buf = protowire.AppendTag(buf, 2, protowire.BytesType)
		buf = protowire.AppendBytes(buf, node)
	}
	if scenarios != 0 {
		buf = protowire.AppendTag(buf, 3, protowire.VarintType)
		buf = protowire.AppendVarint(buf, uint64(scenarios))
	}
	return buf
}

// ReferencedObjects returns the ConfigMaps, Secrets and ServiceAccount the
// harness pretends exist for a pod, so that a real cluster can be given them.
func ReferencedObjects(pod *v1.Pod) []interface{} {
	objs := referencedObjects(pod, nil)
	for _, o := range objs {
		switch t := o.(type) {
		case *v1.ConfigMap:
			t.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"}
		case *v1.Secret:
			t.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}
		}
	}
	if sa := pod.Spec.ServiceAccountName; sa != "" && sa != "default" {
		objs = append(objs, &v1.ServiceAccount{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
			ObjectMeta: metav1.ObjectMeta{Name: sa, Namespace: pod.Namespace},
		})
	}
	return objs
}

// KnownBug returns the upstream issue a finding belongs to, or "". It matches
// the cause in the input, not just the symptom, so that another bug with the
// same symptom is still reported as new.
func KnownBug(pod *v1.Pod, f Finding) string {
	if pod == nil {
		return ""
	}
	// checkContainerStateTransition compares init container statuses with the
	// spec by index and drops the update on a mismatch.
	if f.Kind == KindInvariant && strings.Contains(f.Message, "kubelet has no status for pod") &&
		pod.Spec.RestartPolicy != v1.RestartPolicyAlways {
		for i, st := range pod.Status.InitContainerStatuses {
			if i >= len(pod.Spec.InitContainers) || pod.Spec.InitContainers[i].Name != st.Name {
				return "kubernetes/kubernetes#145407"
			}
		}
	}
	return ""
}
