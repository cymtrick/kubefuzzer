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

package kubefuzzapi

import (
	"encoding/json"
	"fmt"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/registry/rest"

	"k8s.io/kubernetes/pkg/api/legacyscheme"
	"k8s.io/kubernetes/pkg/capabilities"
)

// Clusters made by kubeadm, and so by kind, run with --allow-privileged. Without
// it validation refuses every privileged pod.
func init() { capabilities.Setup(true, 0) }

// Admit returns an object as the API server would store it, or an error if the
// server would refuse it. With old it is an update. Other components only ever
// see objects that got through this.
func Admit(gvk schema.GroupVersionKind, obj, old runtime.Object) (runtime.Object, error) {
	return AdmitWith(strategies[gvk.GroupKind()], gvk, obj, old)
}

// AdmitWith does the same with another strategy, such as that of a subresource.
func AdmitWith(strategy rest.RESTCreateStrategy, gvk schema.GroupVersionKind, obj, old runtime.Object) (out runtime.Object, err error) {
	defer func() {
		if r := recover(); r != nil { // found and reported by FuzzAPI, not here
			out, err = nil, fmt.Errorf("panic in the API server code: %v", r)
		}
	}()
	in, err := toInternal(gvk, obj)
	if err != nil {
		return nil, err
	}
	if strategy == nil {
		return nil, fmt.Errorf("%s: no strategy", gvk)
	}
	m, err := meta.Accessor(in)
	if err != nil {
		return nil, err
	}
	if strategy.NamespaceScoped() && m.GetNamespace() == "" {
		m.SetNamespace("default")
	}
	if old == nil {
		uid := m.GetUID()
		rest.FillObjectMetaSystemFields(m)
		if uid != "" { // a Job's selector is made from its UID
			m.SetUID(uid)
		}
		if m.GetName() == "" && m.GetGenerateName() != "" {
			m.SetName(strategy.GenerateName(m.GetGenerateName()))
		}
		err = rest.BeforeCreate(strategy, requestContext(gvk, m.GetNamespace(), "create"), in)
	} else {
		var was runtime.Object
		if was, err = toInternal(gvk, old); err != nil {
			return nil, err
		}
		updater, ok := strategy.(rest.RESTUpdateStrategy)
		if !ok {
			return nil, fmt.Errorf("%s: no update strategy", gvk)
		}
		err = rest.BeforeUpdate(updater, requestContext(gvk, m.GetNamespace(), "update"), in, was)
	}
	if err != nil {
		return nil, err
	}
	out, err = legacyscheme.Scheme.ConvertToVersion(in, gvk.GroupVersion())
	if err == nil {
		out.GetObjectKind().SetGroupVersionKind(gvk)
	}
	return out, err
}

func toInternal(gvk schema.GroupVersionKind, obj runtime.Object) (runtime.Object, error) {
	obj = obj.DeepCopyObject()
	obj.GetObjectKind().SetGroupVersionKind(gvk)
	data, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	obj, _, err = legacyscheme.Codecs.UniversalDeserializer().Decode(data, &gvk, nil)
	if err != nil {
		return nil, err
	}
	legacyscheme.Scheme.Default(obj)
	return internal(obj, gvk.Group)
}
