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

// Package kubefuzz turns user manifests or fuzzer bytes into pods the kubelet
// would really receive, and runs them through the kubelet harness.
//
// Kubelet only ever sees pods that passed validation (apiserver for normal
// pods, the kubelet's own decoder for static pods). Reporting a crash on a pod
// neither path would accept is a false positive, so every input is pushed
// through the same defaulting + validation first and tagged accordingly.
package kubefuzz

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/kubernetes/pkg/api/legacyscheme"
	podutil "k8s.io/kubernetes/pkg/api/pod"
	"k8s.io/kubernetes/pkg/apis/core"
	_ "k8s.io/kubernetes/pkg/apis/apps/install"
	_ "k8s.io/kubernetes/pkg/apis/batch/install"
	_ "k8s.io/kubernetes/pkg/apis/core/install"
	"k8s.io/kubernetes/pkg/apis/core/v1/helper/qos"
	"k8s.io/kubernetes/pkg/apis/core/validation"
	"k8s.io/kubernetes/pkg/kubelet"
	kubeletconfig "k8s.io/kubernetes/pkg/kubelet/config"
	kubetypes "k8s.io/kubernetes/pkg/kubelet/types"
)

// Origin says which real-world path delivered the pod to the kubelet.
type Origin string

const (
	// OriginAPI: kubectl apply -> apiserver defaulting/validation -> scheduler -> kubelet.
	OriginAPI Origin = "apiserver"
	// OriginStatic: manifest file in the kubelet's staticPodPath.
	OriginStatic Origin = "static-pod"
	// OriginFuzz: fuzzer-generated pod (status and metadata are fuzzed too).
	OriginFuzz Origin = "fuzz"
)

// Input is one pod ready for (or rejected before) the kubelet.
type Input struct {
	Label  string `json:"label"`
	Origin Origin `json:"origin"`
	// Pod is what the kubelet receives. Nil when Rejected.
	Pod *v1.Pod `json:"-"`
	// Rejected means the pod never reaches the kubelet on this path.
	Rejected      bool     `json:"rejected"`
	RejectReasons []string `json:"rejectReasons,omitempty"`
	// APIValid is true when apiserver validation accepts the pod.
	APIValid bool `json:"apiValid"`
	// StatusViaPodsStatus (fuzz inputs only): the fuzzed status is not what
	// the apiserver sets on create, so reaching the kubelet needs a
	// pods/status write; true means ValidatePodStatusUpdate accepts that write.
	StatusViaPodsStatus bool `json:"statusViaPodsStatus,omitempty"`
	// Objects are ConfigMaps/Secrets/ServiceAccounts from the same file,
	// preloaded into the fake apiserver.
	Objects []interface{} `json:"-"`
}

// ValidatePod runs apiserver create validation on a defaulted v1 pod.
func ValidatePod(pod *v1.Pod) []string {
	internal := &core.Pod{}
	if err := legacyscheme.Scheme.Convert(pod, internal, nil); err != nil {
		return []string{fmt.Sprintf("conversion to internal type failed: %v", err)}
	}
	opts := podutil.GetValidationOptionsFromPodSpecAndMeta(&internal.Spec, nil, &internal.ObjectMeta, nil)
	var out []string
	for _, e := range validation.ValidatePodCreate(internal, opts) {
		out = append(out, e.Error())
	}
	return out
}

// ValidatePodStatusUpdate runs the apiserver's pods/status validation for
// newPod replacing oldPod.
func ValidatePodStatusUpdate(newPod, oldPod *v1.Pod) []string {
	n, o := &core.Pod{}, &core.Pod{}
	if err := legacyscheme.Scheme.Convert(newPod, n, nil); err != nil {
		return []string{fmt.Sprintf("conversion to internal type failed: %v", err)}
	}
	if err := legacyscheme.Scheme.Convert(oldPod, o, nil); err != nil {
		return []string{fmt.Sprintf("conversion to internal type failed: %v", err)}
	}
	n.ResourceVersion = "2"
	opts := podutil.GetValidationOptionsFromPodSpecAndMeta(&n.Spec, &o.Spec, &n.ObjectMeta, &o.ObjectMeta)
	opts.ResourceIsPod = true
	var out []string
	for _, e := range validation.ValidatePodStatusUpdate(n, o, opts) {
		out = append(out, "status: "+e.Error())
	}
	return out
}

func stableUID(seed string) types.UID {
	h := sha256.Sum256([]byte(seed))
	x := hex.EncodeToString(h[:16])
	return types.UID(x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32])
}

// admitLikeAPIServer applies what the apiserver and scheduler do to a pod on
// create: defaulting, generateName, status reset, UID, binding to our node.
func admitLikeAPIServer(pod *v1.Pod, seed string, keepStatus bool) {
	legacyscheme.Scheme.Default(pod)
	if pod.Namespace == "" {
		pod.Namespace = metav1.NamespaceDefault
	}
	if pod.Name == "" && pod.GenerateName != "" {
		pod.Name = pod.GenerateName + "kf7q2"
	}
	pod.UID = stableUID(seed)
	if pod.CreationTimestamp.IsZero() {
		pod.CreationTimestamp = metav1.NewTime(time.Now().Add(-time.Second))
	}
	if pod.ResourceVersion == "" {
		pod.ResourceVersion = "1"
	}
	if !keepStatus {
		pod.Status = v1.PodStatus{Phase: v1.PodPending}
	}
	pod.Status.QOSClass = qos.ComputePodQOS(pod)
	pod.Spec.NodeName = kubelet.KubeFuzzNodeName
	if pod.Annotations == nil {
		pod.Annotations = map[string]string{}
	}
	pod.Annotations[kubetypes.ConfigSourceAnnotationKey] = kubetypes.ApiserverSource
	pod.Annotations[kubetypes.ConfigFirstSeenAnnotationKey] = time.Now().Format(time.RFC3339Nano)
}

func apiInput(label string, pod *v1.Pod, objects []interface{}) Input {
	pod = pod.DeepCopy()
	legacyscheme.Scheme.Default(pod)
	if pod.Namespace == "" {
		pod.Namespace = metav1.NamespaceDefault
	}
	in := Input{Label: label, Origin: OriginAPI, Objects: objects}
	if pod.Name == "" && pod.GenerateName == "" {
		in.Rejected = true
		in.RejectReasons = []string{"metadata.name: Required value: name or generateName is required"}
		return in
	}
	admitLikeAPIServer(pod, label, false)
	if errs := ValidatePod(pod); len(errs) > 0 {
		in.Rejected = true
		in.RejectReasons = errs
		return in
	}
	in.APIValid = true
	in.Pod = pod
	return in
}

func staticInput(label, path string, doc []byte) Input {
	in := Input{Label: label, Origin: OriginStatic}
	parsed, pod, err := kubeletconfig.KubeFuzzDecodeStaticPod(doc, path, types.NodeName(kubelet.KubeFuzzNodeName))
	if !parsed || err != nil {
		in.Rejected = true
		if err == nil {
			err = errors.New("not a pod")
		}
		in.RejectReasons = []string{"kubelet static-pod decoder: " + err.Error()}
		return in
	}
	// The config mux adds these after decoding (pkg/kubelet/config/config.go).
	pod.Annotations[kubetypes.ConfigSourceAnnotationKey] = kubetypes.FileSource
	pod.Annotations[kubetypes.ConfigFirstSeenAnnotationKey] = time.Now().Format(time.RFC3339Nano)
	pod.ResourceVersion = "1"
	in.APIValid = true // the kubelet decoder runs ValidatePodCreate itself
	in.Pod = pod
	return in
}

// templatePod turns a workload's pod template into the pod its controller
// would create.
func templatePod(owner metav1.ObjectMeta, kind string, tmpl v1.PodTemplateSpec) *v1.Pod {
	pod := &v1.Pod{ObjectMeta: *tmpl.ObjectMeta.DeepCopy(), Spec: *tmpl.Spec.DeepCopy()}
	pod.Namespace = owner.Namespace
	pod.Name = ""
	pod.GenerateName = strings.ToLower(owner.Name) + "-"
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: kind, Name: owner.Name, UID: stableUID("owner/" + owner.Name),
		Controller: boolPtr(true),
	}}
	return pod
}

func boolPtr(b bool) *bool { return &b }

// InputsFromYAML parses a (multi-document) manifest. Bare Pods are checked on
// both the apiserver and the static-pod path; workloads on the apiserver path
// via their pod template.
func InputsFromYAML(path string, data []byte) ([]Input, error) {
	reader := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
	type doc struct {
		raw []byte
		obj runtime.Object
		idx int
	}
	var docs []doc
	var objects []interface{}
	var out []Input
	for idx := 1; ; idx++ {
		raw, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return out, fmt.Errorf("%s: reading document %d: %w", path, idx, err)
		}
		if len(bytes.TrimSpace(raw)) == 0 || isOnlyComments(raw) {
			continue
		}
		jsonData, err := utilyaml.ToJSON(raw)
		if err != nil {
			out = append(out, Input{Label: fmt.Sprintf("%s#%d", path, idx), Origin: OriginAPI, Rejected: true,
				RejectReasons: []string{"YAML syntax: " + err.Error()}})
			continue
		}
		obj, _, err := legacyscheme.Codecs.UniversalDeserializer().Decode(jsonData, nil, nil)
		if err != nil {
			out = append(out, Input{Label: fmt.Sprintf("%s#%d", path, idx), Origin: OriginAPI, Rejected: true,
				RejectReasons: []string{"decode: " + err.Error()}})
			continue
		}
		switch o := obj.(type) {
		case *v1.ConfigMap, *v1.Secret, *v1.ServiceAccount:
			legacyscheme.Scheme.Default(o)
			if m, ok := o.(metav1.Object); ok && m.GetNamespace() == "" {
				m.SetNamespace(metav1.NamespaceDefault)
			}
			if s, ok := o.(*v1.Secret); ok {
				// The apiserver folds stringData into data on write.
				if s.Data == nil {
					s.Data = map[string][]byte{}
				}
				for k, v := range s.StringData {
					s.Data[k] = []byte(v)
				}
				s.StringData = nil
			}
			objects = append(objects, o)
		}
		docs = append(docs, doc{raw: raw, obj: obj, idx: idx})
	}

	for _, d := range docs {
		legacyscheme.Scheme.Default(d.obj)
		label := func(kind string, meta metav1.ObjectMeta) string {
			ns := meta.Namespace
			if ns == "" {
				ns = "default"
			}
			return fmt.Sprintf("%s#%d %s %s/%s", path, d.idx, kind, ns, meta.Name)
		}
		withNS := func(meta metav1.ObjectMeta) metav1.ObjectMeta {
			if meta.Namespace == "" {
				meta.Namespace = metav1.NamespaceDefault
			}
			return meta
		}
		switch o := d.obj.(type) {
		case *v1.Pod:
			out = append(out, apiInput(label("Pod", o.ObjectMeta), o, objects))
			out = append(out, staticInput(label("Pod", o.ObjectMeta), path, d.raw))
		case *appsv1.Deployment:
			out = append(out, apiInput(label("Deployment", o.ObjectMeta), templatePod(withNS(o.ObjectMeta), "ReplicaSet", o.Spec.Template), objects))
		case *appsv1.ReplicaSet:
			out = append(out, apiInput(label("ReplicaSet", o.ObjectMeta), templatePod(withNS(o.ObjectMeta), "ReplicaSet", o.Spec.Template), objects))
		case *appsv1.StatefulSet:
			p := templatePod(withNS(o.ObjectMeta), "StatefulSet", o.Spec.Template)
			p.GenerateName, p.Name = "", o.Name+"-0"
			p.Spec.Hostname, p.Spec.Subdomain = p.Name, o.Spec.ServiceName
			out = append(out, apiInput(label("StatefulSet", o.ObjectMeta), p, objects))
		case *appsv1.DaemonSet:
			out = append(out, apiInput(label("DaemonSet", o.ObjectMeta), templatePod(withNS(o.ObjectMeta), "DaemonSet", o.Spec.Template), objects))
		case *batchv1.Job:
			out = append(out, apiInput(label("Job", o.ObjectMeta), templatePod(withNS(o.ObjectMeta), "Job", o.Spec.Template), objects))
		case *batchv1.CronJob:
			out = append(out, apiInput(label("CronJob", o.ObjectMeta), templatePod(withNS(o.ObjectMeta), "Job", o.Spec.JobTemplate.Spec.Template), objects))
		case *v1.ReplicationController:
			if o.Spec.Template != nil {
				out = append(out, apiInput(label("ReplicationController", o.ObjectMeta), templatePod(withNS(o.ObjectMeta), "ReplicationController", *o.Spec.Template), objects))
			}
		}
	}
	return out, nil
}

func isOnlyComments(raw []byte) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") && t != "---" {
			return false
		}
	}
	return true
}

// FuzzMode controls how fuzzer pods that fail API validation are handled.
type FuzzMode string

const (
	// FuzzValidOnly skips pods the apiserver would reject (no false positives).
	FuzzValidOnly FuzzMode = "valid"
	// FuzzAll runs everything; findings on invalid pods are tagged apiValid=false.
	FuzzAll FuzzMode = "all"
)

// InputFromProto decodes protobuf-encoded Pod (and optional Node) bytes from
// the fuzzer. ok=false means the bytes are not a decodable pod.
func InputFromProto(podBytes []byte, mode FuzzMode) (in Input, ok bool) {
	pod := &v1.Pod{}
	if err := pod.Unmarshal(podBytes); err != nil {
		return Input{}, false
	}
	return InputFromPod(pod, mode), true
}

// DropStatus gives a fuzzed pod the status of a freshly created one, so that
// any finding is caused by the spec and reachable with a plain pod create.
func DropStatus(pod *v1.Pod) { pod.Status = v1.PodStatus{Phase: v1.PodPending} }

// InputFromPod prepares a fuzzer pod. Status is kept, because after a kubelet
// restart the kubelet receives pods whose status it wrote earlier.
func InputFromPod(pod *v1.Pod, mode FuzzMode) Input {
	pod = pod.DeepCopy()
	clampLifecycleSleep(pod)
	admitLikeAPIServer(pod, "fuzz/"+pod.Namespace+"/"+pod.Name, true)
	in := Input{Label: fmt.Sprintf("fuzz %s/%s", pod.Namespace, pod.Name), Origin: OriginFuzz, Pod: pod}
	errs := ValidatePod(pod)
	if len(errs) == 0 {
		// The status was fuzzed too; only a pods/status write can put it there.
		created := pod.DeepCopy()
		created.Status = v1.PodStatus{Phase: v1.PodPending, QOSClass: pod.Status.QOSClass}
		errs = ValidatePodStatusUpdate(pod, created)
		in.StatusViaPodsStatus = len(errs) == 0
	}
	if len(errs) > 0 {
		in.RejectReasons = errs
		if mode != FuzzAll {
			in.Rejected = true
			in.Pod = nil
		}
		return in
	}
	in.APIValid = true
	return in
}

// clampLifecycleSleep caps postStart/preStop sleep actions at 1s for fuzz
// inputs. The kubelet blocks container start on postStart by design; in a
// real kubelet that stalls one pod worker, but the harness runs pod work
// synchronously, so a fuzzed "sleep: 3600" would stall the whole fuzzer and
// show up as a (false) timeout. check/watch keep the user's real values.
func clampLifecycleSleep(pod *v1.Pod) {
	clamp := func(h *v1.LifecycleHandler) {
		if h != nil && h.Sleep != nil && h.Sleep.Seconds > 1 {
			h.Sleep.Seconds = 1
		}
	}
	fix := func(l *v1.Lifecycle) {
		if l != nil {
			clamp(l.PostStart)
			clamp(l.PreStop)
		}
	}
	for i := range pod.Spec.InitContainers {
		fix(pod.Spec.InitContainers[i].Lifecycle)
	}
	for i := range pod.Spec.Containers {
		fix(pod.Spec.Containers[i].Lifecycle)
	}
	for i := range pod.Spec.EphemeralContainers {
		fix(pod.Spec.EphemeralContainers[i].Lifecycle)
	}
}
