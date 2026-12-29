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

// Package kubefuzzworld runs small sets of related objects through one real
// component: the scheduler, a controller or kube-proxy. The objects first pass
// the API server's own checks, so a panic here can be caused by a client.
package kubefuzzworld

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/utils/ptr"

	"k8s.io/kubernetes/pkg/api/legacyscheme"
	"k8s.io/kubernetes/pkg/kubefuzzapi"
)

// Object is one seed of a component.
type Object struct {
	GVK  schema.GroupVersionKind
	Seed runtime.Object
}

// World is one input: the objects a component sees, and later versions of some.
type World struct {
	Component string
	Objects   []runtime.Object // stored form
	Updated   []runtime.Object // same order, nil if unchanged
	Mutated   int              // objects that differ from their seed
	Findings  []kubefuzzapi.Finding
	Trace     []string // what the component did, for the tests
	step      string
}

type runner func(ctx context.Context, w *World)

// components maps a name to its code. The seeds are in testdata/<name>.yaml.
var components = map[string]runner{}

var current atomic.Pointer[World]

func init() {
	// Components start goroutines whose panics no caller can recover. They all
	// go through HandleCrash, which records them here. In production the same
	// panic ends the process, because ReallyCrash is true there.
	utilruntime.ReallyCrash = false
	utilruntime.PanicHandlers = []func(context.Context, interface{}){func(_ context.Context, r interface{}) {
		if w := current.Load(); w != nil {
			w.report("panic", fmt.Sprint(r), string(debug.Stack()))
		}
	}}
}

var reporting = make(chan struct{}, 1)

func (w *World) report(kind, msg, stack string) {
	reporting <- struct{}{}
	defer func() { <-reporting }()
	w.Findings = append(w.Findings, kubefuzzapi.NewFinding(kind, w.Component, w.step, msg, stack))
}

// Run gives the world to its component.
func (w *World) Run() {
	current.Store(w)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			w.report("panic", fmt.Sprint(r), string(debug.Stack()))
		}
	}()
	components[w.Component](ctx, w)
}

// JSON is the world as a list that kubectl understands.
func (w *World) JSON() []byte {
	b, _ := json.MarshalIndent(map[string]interface{}{"apiVersion": "v1", "kind": "List", "items": w.Objects, "updated": w.Updated}, "", " ")
	return b
}

// Load reads the seeds of a component. Object names are used by the harness.
func Load(data []byte) ([]Object, error) {
	var out []Object
	r := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
	for {
		doc, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		js, err := utilyaml.ToJSON(doc)
		if err != nil {
			return nil, err
		}
		if string(js) == "null" {
			continue
		}
		obj, gvk, err := legacyscheme.Codecs.UniversalDeserializer().Decode(js, nil, nil)
		if err != nil {
			return nil, fmt.Errorf("%w\n%s", err, doc)
		}
		out = append(out, Object{*gvk, obj})
	}
}

// Build makes a world from seeds and two edit scripts. Every 5 bytes of a script
// are an object number and one edit. An object the API server refuses after its
// edits is replaced by its seed, so one bad edit does not waste the input.
func Build(name string, seeds []Object, script, update []byte, words []string) (*World, error) {
	w := &World{Component: name}
	edits, later := split(script, len(seeds)), split(update, len(seeds))
	link := len(script) == 0 || script[0]&3 != 0
	for i, s := range seeds {
		stored, err := admit(s, nil, edits[i], words, i)
		if err == nil && len(edits[i]) > 0 {
			w.Mutated++
		}
		if err != nil {
			if stored, err = admit(s, nil, nil, nil, i); err != nil {
				return nil, fmt.Errorf("seed %d of %s is refused: %w", i, name, err)
			}
		}
		w.Objects = append(w.Objects, stored)
	}
	if link {
		relink(w.Objects)
	}
	for i, s := range seeds {
		var next runtime.Object
		if len(later[i]) > 0 {
			next, _ = admit(Object{s.GVK, w.Objects[i]}, w.Objects[i], later[i], words, i)
		}
		w.Updated = append(w.Updated, next)
	}
	return w, nil
}

func split(script []byte, n int) [][]byte {
	out := make([][]byte, n)
	for ; len(script) >= 5; script = script[5:] {
		i := int(script[0]>>2) % n
		out[i] = append(out[i], script[1:5]...)
	}
	return out
}

var born = metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

func admit(s Object, old runtime.Object, script []byte, words []string, i int) (runtime.Object, error) {
	obj := s.Seed.DeepCopyObject()
	if len(script) > 0 {
		kubefuzzapi.Mutate(obj, script, words)
	}
	clamp(obj)
	service(obj, i)
	uid := types.UID(fmt.Sprintf("00000000-0000-0000-0000-%012d", i+1))
	if m, err := meta.Accessor(obj); err == nil {
		m.SetUID(uid)
	}
	stored, err := kubefuzzapi.Admit(s.GVK, obj, old)
	if err != nil {
		return nil, err
	}
	m, err := meta.Accessor(stored)
	if err != nil {
		return nil, err
	}
	seed, _ := meta.Accessor(s.Seed)
	// Lookups between the seeds use these. Edits to names are fuzzed in FuzzAPI.
	m.SetName(seed.GetName())
	m.SetNamespace(seed.GetNamespace())
	m.SetUID(uid)
	m.SetCreationTimestamp(born)
	m.SetResourceVersion("1")
	if old != nil {
		m.SetResourceVersion("2")
	}
	// Status is written by trusted components, so it keeps the seed's value.
	from, to := reflect.ValueOf(s.Seed).Elem().FieldByName("Status"), reflect.ValueOf(stored).Elem().FieldByName("Status")
	if from.IsValid() && to.IsValid() {
		to.Set(reflect.ValueOf(s.Seed.DeepCopyObject()).Elem().FieldByName("Status"))
	}
	return stored, nil
}

// clamp keeps counts small: two billion replicas would only exhaust memory.
func clamp(obj runtime.Object) {
	spec := reflect.ValueOf(obj).Elem().FieldByName("Spec")
	if !spec.IsValid() || spec.Kind() != reflect.Struct {
		return
	}
	jobs := []reflect.Value{spec}
	if t := spec.FieldByName("JobTemplate"); t.IsValid() {
		jobs = append(jobs, t.FieldByName("Spec"))
	}
	for _, s := range jobs {
		for _, n := range []string{"Replicas", "Parallelism", "Completions"} {
			f := s.FieldByName(n)
			if f.IsValid() && f.Kind() == reflect.Pointer && !f.IsNil() && f.Elem().Kind() == reflect.Int32 && f.Elem().Int() > 8 {
				f.Set(reflect.ValueOf(ptr.To(int32(f.Elem().Int()%8 + 1))))
			}
		}
	}
}

// service fills in what the API server allocates for a Service.
func service(obj runtime.Object, i int) {
	s, ok := obj.(*v1.Service)
	if !ok || s.Spec.Type == v1.ServiceTypeExternalName || s.Spec.ClusterIP != "" {
		return
	}
	s.Spec.ClusterIP = fmt.Sprintf("172.30.0.%d", 10+i)
	s.Spec.ClusterIPs = []string{s.Spec.ClusterIP}
}

// relink makes edited selectors still match the pods and workloads of the world.
func relink(objs []runtime.Object) {
	var sel map[string]string
	for _, o := range objs {
		spec := reflect.ValueOf(o).Elem().FieldByName("Spec")
		if !spec.IsValid() || spec.Kind() != reflect.Struct {
			continue
		}
		f := spec.FieldByName("Selector")
		if !f.IsValid() {
			continue
		}
		switch v := f.Interface().(type) {
		case *metav1.LabelSelector:
			if v != nil {
				sel = v.MatchLabels
			}
		case map[string]string:
			sel = v
		}
		if len(sel) > 0 {
			break
		}
	}
	for _, o := range objs {
		if p, ok := o.(*v1.Pod); ok && len(sel) > 0 {
			if p.Labels == nil {
				p.Labels = map[string]string{}
			}
			for k, v := range sel {
				p.Labels[k] = v
			}
		}
	}
}

// canary panics when a planted word is in a label, to test the detectors:
// "...recovered" on this goroutine, "...goroutine" where nobody can recover it.
func canary(w *World, word string) {
	if word == "" {
		return
	}
	for _, o := range w.Objects {
		m, _ := meta.Accessor(o)
		for _, v := range m.GetLabels() {
			if !strings.Contains(v, word) {
				continue
			}
			var planted *World
			if strings.HasSuffix(word, "goroutine") {
				done := make(chan struct{})
				go func() { defer close(done); planted.Mutated++ }()
				<-done
			}
			planted.Mutated++
		}
	}
}
