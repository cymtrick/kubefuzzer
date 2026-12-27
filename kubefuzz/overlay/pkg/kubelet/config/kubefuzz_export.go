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

// KubeFuzz overlay file: exposes the kubelet's own static-pod decoder so a
// manifest can be checked exactly the way /etc/kubernetes/manifests files are.

package config

import (
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"
	api "k8s.io/kubernetes/pkg/apis/core"
)

// KubeFuzzDecodeStaticPod runs the same decode -> defaults -> validation ->
// conversion path the file source (file.go) uses for one manifest document.
// parsed reports whether the bytes were recognised as a Pod at all.
func KubeFuzzDecodeStaticPod(data []byte, source string, nodeName types.NodeName) (parsed bool, pod *v1.Pod, err error) {
	logger := klog.Background()
	return tryDecodeSinglePod(logger, data, func(logger klog.Logger, p *api.Pod) error {
		return applyDefaults(logger, p, source, true, nodeName)
	})
}
